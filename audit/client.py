"""Producer side of the audit socket. This is the only audit module a producer imports."""
from __future__ import annotations

import asyncio
from pathlib import Path

from audit.protocol import (
    CLOSE_RUN, EventDraft, MAX_FRAME, OPEN_RUN, PING, ProtocolError, SUBMIT, Stamped, decode, encode,
)


class AuditUnavailable(Exception):
    """The writer did not durably acknowledge. The caller must not act on what it tried to record."""


class EventClient:
    def __init__(self, socket: Path, *, timeout_s: float = 2.0) -> None:
        self._socket = socket
        self._timeout = timeout_s

    async def submit(self, draft: EventDraft) -> Stamped:
        """Frame, send, await the ack. Never retries: a timed-out submit may already be written, and a retry would
        duplicate it."""
        return await self._call({"op": SUBMIT, "type": draft.type, "actor": draft.actor, "fields": dict(draft.fields)})

    async def open_run(self, manifest_digest: str, image_digest: str) -> Stamped:
        return await self._call({"op": OPEN_RUN, "manifest_digest": manifest_digest, "image_digest": image_digest})

    async def close_run(self, reason: str) -> Stamped:
        return await self._call({"op": CLOSE_RUN, "reason": reason})

    async def ping(self) -> Stamped:
        """Reachability, and the writer's run state in `event["state"]`."""
        return await self._call({"op": PING})

    async def _call(self, frame: dict) -> Stamped:
        try:
            return await asyncio.wait_for(self._roundtrip(frame), self._timeout)
        except AuditUnavailable:
            raise
        except (OSError, EOFError, asyncio.TimeoutError, ProtocolError, ValueError, TypeError, asyncio.LimitOverrunError) as exc:
            raise AuditUnavailable(f"{type(exc).__name__}: {exc}") from exc

    async def _roundtrip(self, frame: dict) -> Stamped:
        reader, writer = await asyncio.open_unix_connection(str(self._socket), limit=MAX_FRAME)
        try:
            writer.write(encode(frame))
            await writer.drain()
            line = await reader.readline()
            if not line:
                raise EOFError("writer closed the connection without an ack")
            ack = decode(line)
        finally:
            writer.close()
        if not ack.get("ok"):
            raise AuditUnavailable(str(ack.get("error", "writer refused")))
        return Stamped(ack.get("event") or {})

