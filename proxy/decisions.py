"""The one path from a Decision to a `scope.decision` event."""
from __future__ import annotations

from dataclasses import replace
from typing import Callable

from audit.client import AuditUnavailable, EventClient
from audit.protocol import EventDraft, Stamped
from scope.model import Decision, LOCAL, Source

CONSECUTIVE_FAILURES_BEFORE_HALT = 3


class _Failures:
    count = 0


class FailClosedSink:
    """Record-then-act with a fail-closed halt: submit a draft, and if the audit writer is unreachable for
    CONSECUTIVE_FAILURES_BEFORE_HALT submits in a row, call on_gap. One sink is shared across every log that must not
    outlive an audit outage, so the count is global and the halt fires once. DecisionLog and the broker's log both
    compose it, so the halt rule lives in one place."""

    def __init__(self, client: EventClient, on_gap: Callable[[str], None], _failures: _Failures | None = None) -> None:
        self._client = client
        self._on_gap = on_gap
        self._failures = _failures or _Failures()

    async def submit(self, draft: EventDraft) -> Stamped:
        try:
            stamped = await self._client.submit(draft)
        except AuditUnavailable:
            self._failures.count += 1
            if self._failures.count >= CONSECUTIVE_FAILURES_BEFORE_HALT:
                self._on_gap(f"{self._failures.count} consecutive audit failures")
            raise
        self._failures.count = 0
        return stamped


class DecisionLog:
    def __init__(
        self, client: EventClient, on_gap: Callable[[str], None], source: Source = LOCAL, _sink: FailClosedSink | None = None,
    ) -> None:
        self._on_gap = on_gap
        self._source = source
        self._sink = _sink or FailClosedSink(client, on_gap)

    def for_source(self, source: Source) -> "DecisionLog":
        return DecisionLog(None, self._on_gap, source, self._sink)

    async def record(self, d: Decision) -> Stamped:
        """Log, then act. Raises AuditUnavailable and the caller refuses the action. Sustained failure halts the gate,
        because an audit outage must not leave the allowlist open."""
        if d.source == LOCAL:
            d = replace(d, source=self._source)
        return await self._sink.submit(EventDraft("scope.decision", "system", d.fields()))

    async def record_after_the_fact(self, d: Decision) -> None:
        """For a decision the kernel already enforced. A failed submit cannot undo the packet, so a silent audit gap is
        closed by halting."""
        try:
            await self.record(d)
        except AuditUnavailable as exc:
            self._on_gap(f"could not record an enforced decision: {exc}")
