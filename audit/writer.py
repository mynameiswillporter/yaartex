"""The single owner of seq. The only module that imports stream.events.Emitter.

Producers send drafts over per-producer unix sockets. One task takes every draft that has arrived, stamps them in
arrival order through the Emitter, fsyncs once, then acks the batch. A producer acts only after its ack, so a decision's
seq precedes every event the decided action causes.
"""
from __future__ import annotations

import argparse
import asyncio
import os
import sys
from collections import Counter
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Mapping, Sequence

from audit.protocol import (
    CLOSE_RUN, MAX_FRAME, OPEN_RUN, PING, ProducerGrant, ProtocolError, RUN_TYPES, SUBMIT, decode, encode, grants,
)
from stream.events import Emitter, EventError


class RunState(Enum):
    NOT_OPEN = "not_open"
    OPEN = "open"
    CLOSED = "closed"
    FAILED = "failed"


class WriterFailed(RuntimeError):
    """The sink failed after validation. Permanent: Emitter's counter has no safe way back."""


class FsyncSink:
    """Emitter writes lines here; durability is `commit`, so a batch costs one fsync."""

    def __init__(self, path: Path) -> None:
        self._fh = open(path, "a", encoding="utf-8")

    def write(self, text: str) -> int:
        return self._fh.write(text)

    def flush(self) -> None:
        pass

    def commit(self) -> None:
        self._fh.flush()
        os.fsync(self._fh.fileno())

    def close(self) -> None:
        self._fh.close()


@dataclass
class _Pending:
    grant: ProducerGrant
    frame: dict
    reply: asyncio.Future


class SequencedWriter:
    def __init__(
        self, engagement_id: str, sink: FsyncSink, grants: Sequence[ProducerGrant], manifest_digest: str
    ) -> None:
        self.engagement_id = engagement_id
        self.manifest_digest = manifest_digest
        self.state = RunState.NOT_OPEN
        self._sink = sink
        self._grants = tuple(grants)
        self._emitter: Emitter | None = None
        self._totals: Counter[str] = Counter()
        self._queue: asyncio.Queue[_Pending] = asyncio.Queue()

    def open_run(self, manifest_digest: str, image_digest: str) -> dict:
        """Refuses a run whose digest is not the one this writer was provisioned for."""
        if manifest_digest != self.manifest_digest:
            raise ProtocolError(f"run digest {manifest_digest} != provisioned digest {self.manifest_digest}")
        if self.state is RunState.OPEN:
            raise ProtocolError("a run is already open")
        self._emitter = Emitter(self._sink, self.engagement_id)
        self._totals = Counter()
        self.state = RunState.OPEN
        return self._emit("run.start", "system", {"manifest_digest": manifest_digest, "image_digest": image_digest})

    def close_run(self, reason: str) -> dict:
        if self.state is not RunState.OPEN:
            raise ProtocolError("no open run")
        totals = {"events": sum(self._totals.values()), "by_type": dict(sorted(self._totals.items()))}
        event = self._emit("run.end", "system", {"quiescence_reason": reason, "totals": totals})
        self.state = RunState.CLOSED
        return event

    def _emit(self, type: str, actor: str, fields: Mapping[str, object]) -> dict:
        assert self._emitter is not None
        try:
            event = self._emitter.emit(type, actor, **fields)
        except EventError:
            raise
        except Exception as exc:
            self.state = RunState.FAILED
            raise WriterFailed(f"{type}: {exc}") from exc
        self._totals[type] += 1
        return event

    def _apply(self, p: _Pending) -> dict:
        """Stamp one frame. Returns the ack; a rejected draft burns no seq."""
        try:
            op = p.frame["op"]
            if self.state is RunState.FAILED:
                raise WriterFailed("writer has failed")
            if op == PING:
                return {"ok": True, "event": {"state": self.state.value}}
            if op in (OPEN_RUN, CLOSE_RUN):
                if op not in p.grant.controls:
                    raise ProtocolError(f"{p.grant.name} may not {op}")
                if op == OPEN_RUN:
                    return {"ok": True, "event": self.open_run(str(p.frame["manifest_digest"]), str(p.frame["image_digest"]))}
                return {"ok": True, "event": self.close_run(str(p.frame["reason"]))}
            if op != SUBMIT:
                raise ProtocolError(f"unknown op: {op!r}")
            etype, actor = p.frame["type"], p.frame["actor"]
            if etype in RUN_TYPES or actor not in p.grant.allowed.get(etype, ()):
                raise ProtocolError(f"{p.grant.name} may not submit {etype!r} as {actor!r}")
            if self.state is not RunState.OPEN:
                raise ProtocolError(f"no open run (state {self.state.value})")
            fields = p.frame["fields"]
            if not isinstance(fields, dict):
                raise ProtocolError("fields must be an object")
            return {"ok": True, "event": self._emit(etype, actor, fields)}
        except WriterFailed as exc:
            return {"ok": False, "error": f"writer failed: {exc}"}
        except (ProtocolError, EventError, KeyError, TypeError) as exc:
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    async def serve(self) -> None:
        """Run until the writer fails. Raises WriterFailed so the process exits non-zero and its healthcheck flips."""
        servers = []
        for grant in self._grants:
            grant.socket.parent.mkdir(parents=True, exist_ok=True)
            grant.socket.unlink(missing_ok=True)
            servers.append(
                await asyncio.start_unix_server(lambda r, w, g=grant: self._connection(g, r, w), str(grant.socket), limit=MAX_FRAME, backlog=512)
            )
            os.chmod(grant.socket, 0o666)
        try:
            while self.state is not RunState.FAILED:
                batch = [await self._queue.get()]
                while not self._queue.empty():
                    batch.append(self._queue.get_nowait())
                acks = [self._apply(p) for p in batch]
                if self.state is not RunState.FAILED:
                    try:
                        self._sink.commit()
                    except Exception:
                        self.state = RunState.FAILED
                if self.state is RunState.FAILED:
                    acks = [{"ok": False, "error": "writer failed: events in this batch are not durable"}] * len(batch)
                for p, ack in zip(batch, acks):
                    p.reply.set_result(ack)
            while not self._queue.empty():
                self._queue.get_nowait().reply.set_result({"ok": False, "error": "writer failed"})
            raise WriterFailed("sink failed; this writer will not accept further events")
        finally:
            for s in servers:
                s.close()
            self._sink.close()

    async def _connection(self, grant: ProducerGrant, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while line := await reader.readline():
                try:
                    pending = _Pending(grant, decode(line), asyncio.get_running_loop().create_future())
                except ProtocolError as exc:
                    ack = {"ok": False, "error": str(exc)}
                else:
                    if self.state is RunState.FAILED:
                        ack = {"ok": False, "error": "writer failed"}
                    else:
                        self._queue.put_nowait(pending)
                        ack = await pending.reply
                writer.write(encode({"op": "ack", **ack}))
                await writer.drain()
        except (ConnectionError, asyncio.LimitOverrunError, ValueError):
            pass
        finally:
            writer.close()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="ARTEX audit writer")
    ap.add_argument("--engagement", required=True)
    ap.add_argument("--manifest-digest", required=True)
    ap.add_argument("--sink", type=Path, required=True)
    ap.add_argument("--socket-dir", type=Path, required=True)
    args = ap.parse_args(argv)
    writer = SequencedWriter(args.engagement, FsyncSink(args.sink), grants(args.socket_dir), args.manifest_digest)
    try:
        asyncio.run(writer.serve())
    except WriterFailed as exc:
        print(f"audit writer failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
