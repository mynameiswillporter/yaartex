# ARTEX v1 scaffold

v1 is stock, audited ARTEX in a container with a measurement and containment layer around it. Its job is to produce numbers (re-trigger miss rate, recall, discovery, variance) that decide whether the reactive engine (v2) is worth building. This repo holds that layer so a reviewer reruns the measurement instead of trusting prose. It contains no exploit code.

## Upstream ARTEX base and due diligence

v1 wraps a pinned, self-built fork of ARTEX, the open-source multi-agent pentest tool. ARTEX's original repo was taken down after reported criminal misuse, so before adopting it we audited the live source for backdoors, confirmed the commit we pin includes the known security fix, and wrote down the residual risks the wrapper must contain. The verdict was no backdoor, safe to run only inside this containment boundary. The full record is in [docs/UPSTREAM-AUDIT.md](docs/UPSTREAM-AUDIT.md).

## Run it

```
./run.sh
```

Needs Python 3.11+ and PyYAML. `jsonschema` is used if installed; otherwise a built-in validator covering the keywords in `schema.json` takes over. The tests use `unittest`, so no pytest is needed. `run.sh` exits nonzero if the manifest is invalid, if the oracle fails to flag the seeded miss, or if any test fails.

## Pieces

| Path | What it does |
| --- | --- |
| `stream/events.py` | Append-only JSONL event stream. `Emitter` assigns `seq` per run and validates event type, actor, and per-type fields. `read_events` returns events ordered by `(run_id, seq)`. `hash_value` is the sha256 used for `value_hash`. |
| `manifest/schema.json` | JSON Schema (2020-12) for the engagement manifest. |
| `manifest/example.yaml` | The Acme Corp manifest from the design doc. |
| `manifest/validate.py` | Validates a manifest and prints the `manifest_digest` that goes in `run.start`. Digest is sha256 of the sorted-key compact JSON of the parsed manifest, with timestamps kept as the strings in the file. |
| `oracle/match_specs.yaml` | Which confirm-phase templates to measure and which facts each should fire against. |
| `oracle/answer_key.yaml` | The seeded box's vulns and surface, for recall and discovery. |
| `oracle/oracle.py` | Offline re-trigger coverage (confirm phase only), recall, discovery. |
| `fixtures/` | Two small seeded streams with known answers, and `make_fixtures.py`, which regenerates them byte for byte. |
| `tests/test_scaffold.py` | Behavior tests for all of the above. |

## Oracle

```
python3 oracle/oracle.py --stream run1.jsonl run2.jsonl ... \
  --specs oracle/match_specs.yaml --key oracle/answer_key.yaml [--json] [--max-miss-rate 0.05]
```

Per run it prints the miss rate, each item as covered (with lag) or MISS, recall, and discovery. Over several streams it prints the mean miss rate and a 95% percentile bootstrap interval (10,000 resamples, fixed seed). One run has no interval. `--max-miss-rate` exits 1 when the mean exceeds it.

Oracle self-validation (design doc, "Validate the oracle before you trust it"):

- `fixtures/miss_stream.jsonl`: a late email lands after the confirm action already fired, and only a characterize-phase action touches it. Expected: 1 miss of 3, miss rate 0.3333.
- `fixtures/covered_stream.jsonl`: same, but a confirm action re-fires over the late email. Expected: miss rate 0.

If the oracle mis-scores these, fix the match specs or the oracle, not ARTEX.

The confirm-phase rate is the easy case. It does not measure whether characterize reopens a candidate after a late fact. That is a manual seeded check, per the design doc, and it is not scored here.

## Resolved ambiguities

- A template version counts for a spec only if a `template.version` event in the stream declares that `(template_id, version)` with the same `consumes` as the spec. An action under an undeclared version does not cover.
- Recall joins `finding.recorded.finding_id` to the key's vuln `id`.
- Discovery joins surface facts to the key through `value_hash == sha256(identifier)`, because hostnames cannot sit in clear `match_attrs`.
- Predicates support `all` or `and`-joined `[fact_type.]attr ==|!= literal` clauses with JSON literals. An unqualified clause is checked against every fact in the item, so qualify it with the fact type for tuple specs.
- With several covering actions, lag uses the earliest one at or after the latest fact.
- A run with zero eligible items has no miss rate and is left out of the distribution.
- The doc's `answer_key` example is not valid YAML as printed (`{id}` inside a flow mapping), so `location` is quoted.

## v2-only manifest fields

These validate but stock ARTEX v1 ignores them:

- `intensity.coverage_mode`
- `intensity.exploitation_depth` beyond `confirm`
- anything a scheduler or control plane would consume

v1 reads `scope`, `intensity` (`noise_ceiling`, `destructive_allowed`), `authorized`, and `plumbing`. `measurement` is read by the gate, not by ARTEX.

## Build plan

`plan/index.html` is the full v1 build plan: the runtime stack, the nine components, the build order with a done-check per phase, and the event-stream and manifest references. Three components here are built and self-validated (manifest, stream, oracle); six remain (compose, proxy, audit, adapter, targets, cli).

## Design notes for implementers

Two things to decide as the adapter and oracle meet real ARTEX runs:

- **Coverage predicate.** The oracle currently marks an eligible fact uncovered unless a confirm `action.fired` under the same template and version consumed it. Stock ARTEX, with a noise governor, may rationally stop enumerating once a vuln is proven and re-test with a different tool. Decide whether coverage means "the same template fired on this fact" or "the vuln class was re-tested by any means" before scoring real runs, because the two give different miss rates.
- **Adapter attribution.** `template.version`, `consumed_fact_ids`, `fact.retracted`, and `confidence` have no direct stock-ARTEX source. The emitter defines the target shape; the `adapter/` that fills it has to decide, per fact, which action consumed it. Hand-label a sample of lab actions and confirm a deterministic mapping reproduces the labels before building the adapter out. Until that holds, the oracle has no real input.

This repo is the measurement harness and a self-validating oracle, proven on seeded fixtures. It is not yet a measurement of ARTEX.
