"""Append-only JSONL event stream: the audit trail and the input to every measurement.

Data shape. Every event is one JSON object carrying the same envelope
(event_id, run_id, engagement_id, seq, ts, type, actor) plus the fields its
type adds (EVENT_FIELDS). Order within a run is (run_id, seq); ts alone is
not trusted to order events.
"""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime
from pathlib import Path
from typing import Callable, IO, Iterator

ENVELOPE = ("event_id", "run_id", "engagement_id", "seq", "ts", "type", "actor")

ACTORS = frozenset({"agent", "scheduler", "capability", "operator", "system"})

EVENT_FIELDS: dict[str, tuple[str, ...]] = {
    "fact.added": ("fact_id", "fact_type", "match_attrs", "value_hash", "provenance", "confidence"),
    "fact.retracted": ("fact_id", "reason"),
    "template.version": (
        "template_id", "version", "consumes", "produces", "noise_cost",
        "state_changing", "min_confidence", "author", "rationale",
    ),
    "action.fired": (
        "action_id", "template_id", "template_version", "consumed_fact_ids", "phase", "noise_cost",
    ),
    "action.result": ("action_id", "outcome", "produced_fact_ids", "evidence_ref", "status"),
    "scope.decision": ("destination", "target", "layer", "verdict", "rule", "source"),
    "broker.decision": ("method", "path", "target", "verdict", "rule", "resolved_id"),
    "finding.recorded": (
        "finding_id", "finding_type", "severity", "class", "from_action_id", "evidence_ref",
    ),
    "defender.event": ("kind", "source"),
    "policy.decision": ("chosen_action_id", "reason", "budget_state"),
    "run.start": ("manifest_digest", "image_digest"),
    "run.end": ("quiescence_reason", "totals"),
}

FIELD_ENUMS: dict[tuple[str, str], frozenset[str]] = {
    ("action.fired", "phase"): frozenset({"confirm", "characterize"}),
    ("scope.decision", "target"): frozenset({"target", "third_party"}),
    ("scope.decision", "layer"): frozenset({"network", "app"}),
    ("scope.decision", "verdict"): frozenset({"allow", "block"}),
    ("broker.decision", "verdict"): frozenset({"allow", "block"}),
    ("defender.event", "kind"): frozenset({"waf_block", "lockout", "honeypot", "ratelimit"}),
}

PROVENANCE_KEYS = ("source", "capability_id", "derived_from")


class EventError(ValueError):
    pass


def hash_value(value: object) -> str:
    """sha256 hex of a sensitive value so the stream never holds client data in the clear."""
    if isinstance(value, bytes):
        raw = value
    elif isinstance(value, str):
        raw = value.encode("utf-8")
    else:
        raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _check_rfc3339_offset(ts: str) -> None:
    try:
        parsed = datetime.fromisoformat(ts)
    except (TypeError, ValueError) as exc:
        raise EventError(f"ts is not RFC3339: {ts!r}") from exc
    if parsed.tzinfo is None:
        raise EventError(f"ts has no UTC offset: {ts!r}")


def validate_event(event: dict) -> None:
    """Reject an event that breaks the envelope or its type's field contract."""
    missing = [k for k in ENVELOPE if k not in event]
    if missing:
        raise EventError(f"missing envelope fields: {missing}")
    etype = event["type"]
    if etype not in EVENT_FIELDS:
        raise EventError(f"unknown event type: {etype!r}")
    if event["actor"] not in ACTORS:
        raise EventError(f"unknown actor: {event['actor']!r}")
    if not isinstance(event["seq"], int) or isinstance(event["seq"], bool) or event["seq"] < 1:
        raise EventError(f"seq must be an int >= 1: {event['seq']!r}")
    for key in ("event_id", "run_id"):
        try:
            uuid.UUID(event[key])
        except (TypeError, ValueError, AttributeError) as exc:
            raise EventError(f"{key} is not a uuid: {event[key]!r}") from exc
    _check_rfc3339_offset(event["ts"])

    expected = set(EVENT_FIELDS[etype])
    present = set(event) - set(ENVELOPE)
    if present != expected:
        raise EventError(
            f"{etype}: missing {sorted(expected - present)} unexpected {sorted(present - expected)}"
        )
    for (t, field), allowed in FIELD_ENUMS.items():
        if t == etype and event[field] not in allowed:
            raise EventError(f"{etype}.{field} must be one of {sorted(allowed)}: {event[field]!r}")
    if etype == "fact.added":
        if not isinstance(event["match_attrs"], dict):
            raise EventError("fact.added.match_attrs must be an object")
        prov = event["provenance"]
        if not isinstance(prov, dict) or set(prov) != set(PROVENANCE_KEYS):
            raise EventError(f"fact.added.provenance must have exactly {PROVENANCE_KEYS}")
        if not isinstance(prov["derived_from"], list):
            raise EventError("provenance.derived_from must be a list")


def _now() -> str:
    return datetime.now().astimezone().isoformat(timespec="milliseconds")


class Emitter:
    """Writes one validated event per line; seq is assigned here and only here."""

    def __init__(
        self,
        sink: str | Path | IO[str],
        engagement_id: str,
        run_id: str | None = None,
        clock: Callable[[], str] = _now,
        new_id: Callable[[], str] = lambda: str(uuid.uuid4()),
    ) -> None:
        self.engagement_id = engagement_id
        self._new_id = new_id
        self.run_id = run_id or str(uuid.uuid4())
        self._clock = clock
        self._seq = 0
        if isinstance(sink, (str, Path)):
            self._fh: IO[str] = open(sink, "a", encoding="utf-8")
            self._owns = True
        else:
            self._fh = sink
            self._owns = False

    def emit(self, type: str, actor: str, /, **fields: object) -> dict:
        # The envelope is stamped here and only here. A caller that smuggles an
        # envelope key through fields could forge seq, run_id, or the timestamp,
        # so reject it before anything is built.
        forged = set(ENVELOPE) & fields.keys()
        if forged:
            raise EventError(f"envelope keys not allowed in fields: {sorted(forged)}")
        event = {
            "event_id": self._new_id(),
            "run_id": self.run_id,
            "engagement_id": self.engagement_id,
            "seq": self._seq + 1,
            "ts": self._clock(),
            "type": type,
            "actor": actor,
            **fields,
        }
        validate_event(event)
        self._fh.write(json.dumps(event, separators=(",", ":"), sort_keys=False) + "\n")
        self._fh.flush()
        # Advance only after the write lands, so a failed write leaves no hole in
        # the sequence: the next emit reuses this number rather than skipping it.
        self._seq += 1
        return event

    def close(self) -> None:
        if self._owns:
            self._fh.close()

    def __enter__(self) -> "Emitter":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def iter_events(path: str | Path) -> Iterator[dict]:
    with open(path, encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError as exc:
                raise EventError(f"{path}:{lineno}: invalid JSON: {exc}") from exc
            validate_event(event)
            yield event


def read_events(path: str | Path) -> list[dict]:
    """Load a JSONL stream ordered by (run_id, seq)."""
    return sorted(iter_events(path), key=lambda e: (e["run_id"], e["seq"]))
