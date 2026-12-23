"""The one path from a Decision to a `scope.decision` event."""
from __future__ import annotations

from dataclasses import replace
from typing import Callable

from audit.client import AuditUnavailable, EventClient
from audit.protocol import EventDraft, Stamped
from scope.model import Decision, LOCAL, Source

CONSECUTIVE_FAILURES_BEFORE_HALT = 3


class _Failures:
    """The consecutive-failure count every attributed view of one log shares, so three bad submits halt the gate whichever
    task's flow they came from."""
    count = 0


class DecisionLog:
    def __init__(
        self, client: EventClient, on_gap: Callable[[str], None], source: Source = LOCAL, _failures: _Failures | None = None,
    ) -> None:
        self._client = client
        self._on_gap = on_gap
        self._source = source
        self._failures = _failures or _Failures()

    def for_source(self, source: Source) -> "DecisionLog":
        """The same log, stamping `source` on every plan decision it records."""
        return DecisionLog(self._client, self._on_gap, source, self._failures)

    async def record(self, d: Decision) -> Stamped:
        """Log, then act. Raises AuditUnavailable and the caller refuses the action. Sustained failure halts the gate,
        because an audit outage must not leave the allowlist open."""
        if d.source == LOCAL:
            d = replace(d, source=self._source)
        try:
            stamped = await self._client.submit(EventDraft("scope.decision", "system", d.fields()))
        except AuditUnavailable:
            self._failures.count += 1
            if self._failures.count >= CONSECUTIVE_FAILURES_BEFORE_HALT:
                self._on_gap(f"{self._failures.count} consecutive audit failures")
            raise
        self._failures.count = 0
        return stamped

    async def record_after_the_fact(self, d: Decision) -> None:
        """For a decision the kernel already enforced. A failed submit cannot undo the packet, so a silent audit gap is
        closed by halting."""
        try:
            await self.record(d)
        except AuditUnavailable as exc:
            self._on_gap(f"could not record an enforced decision: {exc}")
