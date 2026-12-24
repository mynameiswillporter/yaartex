"""What crosses the producer socket. A draft has no seq, run_id, event_id or ts: a producer cannot stamp wrongly."""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

from stream.events import ACTORS, ENVELOPE, EVENT_FIELDS

MAX_FRAME = 1 << 20

RUN_TYPES = frozenset({"run.start", "run.end"})

ADAPTER_ACTORS: Mapping[str, frozenset[str]] = {
    "fact.added": frozenset({"capability", "agent"}),
    "fact.retracted": frozenset({"capability", "agent"}),
    "template.version": frozenset({"agent"}),
    "action.fired": frozenset({"agent", "scheduler"}),
    "action.result": frozenset({"capability"}),
    "finding.recorded": frozenset({"agent"}),
    "defender.event": frozenset({"capability", "agent"}),
    "policy.decision": frozenset({"scheduler", "agent"}),
}
SUBMIT, OPEN_RUN, CLOSE_RUN, PING = "submit", "open_run", "close_run", "ping"


class ProtocolError(ValueError):
    pass


@dataclass(frozen=True)
class EventDraft:
    type: str
    actor: str
    fields: Mapping[str, object]

    def __post_init__(self) -> None:
        if self.type not in EVENT_FIELDS:
            raise ProtocolError(f"unknown event type: {self.type!r}")
        if self.actor not in ACTORS:
            raise ProtocolError(f"unknown actor: {self.actor!r}")
        forged = set(ENVELOPE) & set(self.fields)
        if forged:
            raise ProtocolError(f"envelope keys not allowed in a draft: {sorted(forged)}")
        if set(self.fields) != set(EVENT_FIELDS[self.type]):
            raise ProtocolError(f"{self.type} fields must be exactly {EVENT_FIELDS[self.type]}")


@dataclass(frozen=True)
class Stamped:
    event: Mapping[str, object]

    @property
    def seq(self) -> int:
        return int(self.event["seq"])


@dataclass(frozen=True)
class ProducerGrant:
    """What one producer socket may do. Socket identity is producer identity: only this producer's container mounts it."""
    name: str
    socket: Path
    allowed: Mapping[str, frozenset[str]]
    controls: frozenset[str] = frozenset()


def grants(socket_dir: Path) -> tuple[ProducerGrant, ...]:
    """Every stream event type belongs to exactly one producer (test-enforced)."""
    system = frozenset({"system"})
    return (
        ProducerGrant("proxy", socket_dir / "proxy" / "audit.sock", {"scope.decision": system}),
        ProducerGrant("broker", socket_dir / "broker" / "audit.sock", {"broker.decision": system}),
        ProducerGrant("adapter", socket_dir / "adapter" / "audit.sock", dict(sorted(ADAPTER_ACTORS.items()))),
        ProducerGrant(
            "supervisor",
            socket_dir / "supervisor" / "audit.sock",
            {t: system for t in sorted(RUN_TYPES)},
            controls=frozenset({OPEN_RUN, CLOSE_RUN}),
        ),
    )


def encode(frame: Mapping[str, object]) -> bytes:
    data = json.dumps(frame, separators=(",", ":")).encode("utf-8") + b"\n"
    if len(data) > MAX_FRAME:
        raise ProtocolError("frame too large")
    return data


def decode(line: bytes) -> dict:
    try:
        frame = json.loads(line)
    except ValueError as exc:
        raise ProtocolError(f"frame is not JSON: {exc}") from exc
    if not isinstance(frame, dict) or "op" not in frame:
        raise ProtocolError("frame must be an object with an op")
    return frame
