"""The one path from a Decision to a `scope.decision` event."""
from __future__ import annotations

from typing import Callable

from audit.client import AuditUnavailable, EventClient
from audit.protocol import EventDraft, Stamped
from scope.model import Decision

CONSECUTIVE_FAILURES_BEFORE_HALT = 3


class DecisionLog:
    def __init__(self, client: EventClient, on_gap: Callable[[str], None]) -> None:
        self._client = client
        self._on_gap = on_gap
        self._failures = 0

    async def record(self, d: Decision) -> Stamped:
        """Log, then act. Raises AuditUnavailable and the caller refuses the action. Sustained failure halts the gate,
        because an audit outage must not leave the allowlist open."""
        try:
            stamped = await self._client.submit(EventDraft("scope.decision", "system", d.fields()))
        except AuditUnavailable:
            self._failures += 1
            if self._failures >= CONSECUTIVE_FAILURES_BEFORE_HALT:
                self._on_gap(f"{self._failures} consecutive audit failures")
            raise
        self._failures = 0
        return stamped

    async def record_after_the_fact(self, d: Decision) -> None:
        """For a decision the kernel already enforced. A failed submit cannot undo the packet, so a silent audit gap is
        closed by halting."""
        try:
            await self.record(d)
        except AuditUnavailable as exc:
            self._on_gap(f"could not record an enforced decision: {exc}")
