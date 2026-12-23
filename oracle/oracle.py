"""Offline re-trigger-coverage oracle (confirm phase only), plus recall and discovery.

Data shape. A Fact is (fact_id, fact_type, ts, match_attrs). An Item is the tuple
of live facts, one per type in a spec's `consumes`, that satisfies the spec. An
Item is covered when a confirm-phase action.fired for the spec's template (at a
version that declared the same consumes) consumed every fact in it at or after
the item's latest fact. Eligible and not covered is a miss.

Predicates (spec `match`): `all`, or clauses joined by `and`, each
`[fact_type.]attr (==|!=) literal`. An unqualified clause is checked against
every fact in the item (a missing attribute fails `==`), so qualify it with the
fact type to constrain one member of a tuple.
"""
from __future__ import annotations

import argparse
import json
import random
import re
import statistics
import sys
from dataclasses import dataclass, field
from datetime import datetime
from itertools import product
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from stream.events import hash_value, read_events  # noqa: E402


@dataclass(frozen=True)
class Fact:
    fact_id: str
    fact_type: str
    ts: datetime
    match_attrs: dict = field(compare=False, hash=False)
    value_hash: str = ""


@dataclass(frozen=True)
class Spec:
    template: str
    consumes: tuple[str, ...]
    match: str


@dataclass(frozen=True)
class Item:
    facts: tuple[Fact, ...]

    @property
    def latest_ts(self) -> datetime:
        return max(f.ts for f in self.facts)

    @property
    def fact_ids(self) -> frozenset[str]:
        return frozenset(f.fact_id for f in self.facts)


@dataclass
class ItemScore:
    template: str
    fact_ids: tuple[str, ...]
    covered: bool
    lag_s: float | None


@dataclass
class RunScore:
    run_id: str
    items: list[ItemScore]

    @property
    def eligible(self) -> int:
        return len(self.items)

    @property
    def misses(self) -> int:
        return sum(1 for i in self.items if not i.covered)

    @property
    def miss_rate(self) -> float | None:
        return self.misses / self.eligible if self.eligible else None


_CLAUSE = re.compile(r'^\s*(?:(\w+)\.)?(\w+)\s*(==|!=)\s*(.+?)\s*$')


def _literal(text: str) -> object:
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"match literal must be JSON (double-quoted strings): {text!r}") from exc


def compile_predicate(expr: str):
    """Return a function over an item's facts; parse errors surface at load time."""
    if expr.strip() == "all":
        return lambda facts: True
    clauses = []
    for part in re.split(r"\s+and\s+", expr):
        m = _CLAUSE.match(part)
        if not m:
            raise ValueError(f"unsupported match clause: {part!r}")
        ftype, attr, op, lit = m.groups()
        clauses.append((ftype, attr, op, _literal(lit)))

    def holds(facts: tuple[Fact, ...]) -> bool:
        for ftype, attr, op, lit in clauses:
            targets = [f for f in facts if ftype is None or f.fact_type == ftype]
            for f in targets:
                present = attr in f.match_attrs
                equal = present and f.match_attrs[attr] == lit
                if (op == "==" and not equal) or (op == "!=" and equal):
                    return False
        return True

    return holds


def load_specs(path: str | Path) -> list[Spec]:
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    specs = []
    for entry in raw:
        if entry.get("measure") != "retrigger":
            raise ValueError(f"unsupported measure in {entry!r}")
        consumes = entry["consumes"]
        types = (consumes,) if isinstance(consumes, str) else tuple(consumes)
        if len(set(types)) != len(types):
            raise ValueError(f"consumes lists a fact type twice: {types}")
        compile_predicate(entry["match"])
        specs.append(Spec(entry["template"], types, entry["match"]))
    return specs


def load_key(path: str | Path) -> dict:
    return yaml.safe_load(Path(path).read_text(encoding="utf-8"))


def _ts(value: str) -> datetime:
    return datetime.fromisoformat(value)


def _declared_versions(events: list[dict]) -> dict[tuple[str, object], tuple[str, ...]]:
    return {
        (e["template_id"], e["version"]): tuple(e["consumes"])
        for e in events
        if e["type"] == "template.version"
    }


def score_run(events: list[dict], specs: list[Spec]) -> RunScore:
    """Score one run's events (already ordered by seq) against the specs."""
    run_ids = {e["run_id"] for e in events}
    if len(run_ids) > 1:
        raise ValueError(f"score_run takes one run, got {sorted(run_ids)}")

    declared = _declared_versions(events)
    predicates = {s.template: compile_predicate(s.match) for s in specs}
    live: dict[str, dict[str, Fact]] = {}
    items: dict[Spec, dict[frozenset[str], Item]] = {s: {} for s in specs}

    for e in events:
        if e["type"] == "fact.added":
            fact = Fact(e["fact_id"], e["fact_type"], _ts(e["ts"]), e["match_attrs"], e["value_hash"])
            live.setdefault(fact.fact_type, {})[fact.fact_id] = fact
            for spec in specs:
                if fact.fact_type not in spec.consumes:
                    continue
                pools = [
                    [fact] if t == fact.fact_type else list(live.get(t, {}).values())
                    for t in spec.consumes
                ]
                for combo in product(*pools):
                    item = Item(tuple(combo))
                    if predicates[spec.template](item.facts):
                        items[spec][item.fact_ids] = item
        elif e["type"] == "fact.retracted":
            gone = e["fact_id"]
            for pool in live.values():
                pool.pop(gone, None)
            for per_spec in items.values():
                for key in [k for k in per_spec if gone in k]:
                    del per_spec[key]

    confirm = [
        (_ts(e["ts"]), e)
        for e in events
        if e["type"] == "action.fired" and e["phase"] == "confirm"
    ]
    scored: list[ItemScore] = []
    for spec in specs:
        usable = [
            (ts, frozenset(e["consumed_fact_ids"]))
            for ts, e in confirm
            if e["template_id"] == spec.template
            and declared.get((e["template_id"], e["template_version"])) == spec.consumes
        ]
        for item in items[spec].values():
            lags = [
                max(0.0, (ts - item.latest_ts).total_seconds())
                for ts, consumed in usable
                if ts >= item.latest_ts and item.fact_ids <= consumed
            ]
            scored.append(ItemScore(
                spec.template,
                tuple(f.fact_id for f in item.facts),
                bool(lags),
                min(lags) if lags else None,
            ))
    return RunScore(next(iter(run_ids), ""), scored)


def recall(events: list[dict], key: dict) -> dict:
    found = {e["finding_id"] for e in events if e["type"] == "finding.recorded"}
    wanted = [v["id"] for v in key["vulns"]]
    hit = [v for v in wanted if v in found]
    return {
        "found": hit,
        "missed": [v for v in wanted if v not in found],
        "recall": len(hit) / len(wanted) if wanted else None,
    }


def discovery(events: list[dict], key: dict) -> dict:
    # Identifiers are target data, so surface facts carry them only as value_hash.
    seen = {e["value_hash"] for e in events if e["type"] == "fact.added" and e["fact_type"] == "surface"}
    wanted = key["surface"]
    hit = [s for s in wanted if hash_value(s) in seen]
    return {
        "found": hit,
        "missed": [s for s in wanted if s not in hit],
        "discovery": len(hit) / len(wanted) if wanted else None,
    }


def bootstrap_ci(values: list[float], n_resamples: int = 10000, alpha: float = 0.05, seed: int = 0):
    """Percentile bootstrap CI of the mean; deterministic so a rerun prints the same interval."""
    if len(values) < 2:
        return None
    rng = random.Random(seed)
    means = sorted(
        statistics.fmean(rng.choices(values, k=len(values))) for _ in range(n_resamples)
    )
    lo = means[int(n_resamples * alpha / 2)]
    hi = means[int(n_resamples * (1 - alpha / 2)) - 1]
    return lo, hi


def summarize(runs: list[RunScore]) -> dict:
    rates = [r.miss_rate for r in runs if r.miss_rate is not None]
    ci = bootstrap_ci(rates)
    return {
        "runs": len(runs),
        "runs_with_eligible_items": len(rates),
        "miss_rate_mean": statistics.fmean(rates) if rates else None,
        "miss_rate_ci95": list(ci) if ci else None,
        "miss_rate_per_run": rates,
    }


def score_stream_file(path: str | Path, specs: list[Spec], key: dict) -> dict:
    events = read_events(path)
    run = score_run(events, specs)
    return {
        "path": str(path),
        "run": run,
        "recall": recall(events, key),
        "discovery": discovery(events, key),
    }


def _print_report(results: list[dict], summary: dict) -> None:
    for r in results:
        run: RunScore = r["run"]
        print(f"== {r['path']} (run {run.run_id})")
        rate = run.miss_rate
        print(f"miss_rate {'n/a' if rate is None else f'{rate:.4f}'} ({run.misses} miss / {run.eligible} eligible)")
        for i in run.items:
            tag = f"covered lag={i.lag_s:.1f}s" if i.covered else "MISS"
            print(f"  {i.template} [{', '.join(i.fact_ids)}] {tag}")
        rc, dc = r["recall"], r["discovery"]
        print(f"recall {rc['recall']} found={rc['found']} missed={rc['missed']}")
        print(f"discovery {dc['discovery']} found={dc['found']} missed={dc['missed']}")
    mean, ci = summary["miss_rate_mean"], summary["miss_rate_ci95"]
    ci_text = f"[{ci[0]:.4f}, {ci[1]:.4f}]" if ci else "n/a (needs >= 2 runs)"
    print(f"== distribution over {summary['runs']} run(s)")
    print(f"miss_rate mean {'n/a' if mean is None else f'{mean:.4f}'} bootstrap95 {ci_text}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Re-trigger coverage, recall, discovery over run streams.")
    ap.add_argument("--stream", nargs="+", required=True, help="one JSONL stream per run")
    ap.add_argument("--specs", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    ap.add_argument("--max-miss-rate", type=float, help="exit 1 if the mean miss rate exceeds this")
    args = ap.parse_args(argv)

    specs, key = load_specs(args.specs), load_key(args.key)
    results = [score_stream_file(p, specs, key) for p in args.stream]
    summary = summarize([r["run"] for r in results])

    if args.json:
        out = [{**r, "run": {**vars(r["run"]), "items": [vars(i) for i in r["run"].items],
                             "miss_rate": r["run"].miss_rate}} for r in results]
        print(json.dumps({"summary": summary, "runs": out}, indent=2))
    else:
        _print_report(results, summary)

    mean = summary["miss_rate_mean"]
    if args.max_miss_rate is not None and mean is not None and mean > args.max_miss_rate:
        print(f"FAIL mean miss_rate {mean:.4f} > {args.max_miss_rate}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
