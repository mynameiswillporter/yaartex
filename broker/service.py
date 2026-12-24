"""The broker's service shell: the accept loop on the filtered socket, the record-then-act boundary, and the total
switch that executes a Verdict against the real daemon.

Nothing reaches the daemon before its decision is recorded. Every refusal and every mutating allow is logged first; a
read allow is not, so an audit outage first surfaces on a mutation rather than on a harmless GET. A failed record is a
refusal (503, nothing forwarded); the shared FailClosedSink halts the broker after three in a row and the supervisor
unlinks the filtered socket, so a runner that outlives the audit stream loses all docker access.

The service also holds the boundary guards Unit 1 left to the executor: a chunked request body is refused (the honest
runner frames with Content-Length), an Upgrade is allowed only on a streaming route, and a query key outside the route's
small allow-set is refused. All fail closed.
"""
from __future__ import annotations

import argparse
import asyncio
import dataclasses
import os
import signal
import sys
from http import HTTPStatus
from pathlib import Path
from typing import Callable, assert_never
from urllib.parse import parse_qs

from audit.client import AuditUnavailable, EventClient
from audit.protocol import EventDraft, Stamped
from broker.contract import Refuse, RuleId
from broker.plan import BrokerPlan, BrokerPlanError, load_plan
from broker.policy import (
    UNKNOWN_ROUTE, BrokerEvent, Call, Deps, Effect, Hijack, Pass, Redirect, Route, Ruling, Verdict, decide, match,
)
from broker.resolve import Resolver
from proxy.decisions import FailClosedSink
from proxy.http1 import Malformed, parse_head, pump, read_head, serialize_head
from scope.paths import Ambiguous, canonical_segments

MAX_BODY = 1 << 20
BODY_TIMEOUT_S = 30.0

# _pipelined reads this private attribute of asyncio.StreamReader to see bytes buffered past a request's framing (S2).
# It is asserted present at startup so a future asyncio rename fails loud instead of letting the guard read a default.
_BUFFER_ATTR = "_buffer"


def assert_stream_buffer_attr() -> None:
    """Fail loud if asyncio's StreamReader no longer exposes the private buffer the pipelined-bytes guard reads. A silent
    rename would make _pipelined see an empty buffer and splice pipelined bytes into a hijack unjudged (S2, fail-open)."""
    if not hasattr(asyncio.StreamReader(), _BUFFER_ATTR):
        raise RuntimeError(
            f"asyncio.StreamReader has no {_BUFFER_ATTR!r}: the broker's pipelined-bytes guard would fail open")

# The query keys ARTEX's runner sends per route (sandbox/docker.go). A key outside its route's set is refused; a route
# absent here accepts no query at all.
QUERY_ALLOW: dict[str, frozenset[str]] = {
    "container.list": frozenset({"all", "filters"}),
    "network.list": frozenset({"filters"}),
    "container.create": frozenset({"name"}),
    "container.delete": frozenset({"force", "v"}),
}


class BrokerLog:
    """The one path from a BrokerEvent to a broker.decision event, fail-closed via the shared sink so the 3-strike halt
    rule is the same code the gate's DecisionLog runs."""

    def __init__(self, client: EventClient, on_gap: Callable[[str], None], _sink: FailClosedSink | None = None) -> None:
        self._sink = _sink or FailClosedSink(client, on_gap)

    async def record(self, event: BrokerEvent) -> Stamped:
        return await self._sink.submit(EventDraft("broker.decision", "system", event.fields()))


@dataclasses.dataclass(frozen=True)
class BrokerDeps:
    plan: BrokerPlan
    resolver: Resolver
    log: BrokerLog
    docker_socket: Path


async def serve_request(deps: BrokerDeps, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """Decide one request and forward it, or refuse it. Record-then-act: the ruling is logged before a daemon byte is
    written, and a failed log refuses with 503."""
    try:
        try:
            head = parse_head(await read_head(reader), allow_upgrade=True)
        except Malformed as exc:
            await _reply(writer, 400, f"http.malformed: {exc}")
            return
        rawpath, _, query_string = head.path.partition("?")
        ruling, route, call = await _rule(deps, head, rawpath, query_string, reader)
        if isinstance(ruling.verdict, Refuse) or (route is not None and route.effect is Effect.MUTATE):
            try:
                await deps.log.record(ruling.event)
            except AuditUnavailable:
                await _reply(writer, 503, "audit.unavailable")
                return
        await _execute(deps, ruling.verdict, head, call, reader, writer)
    except (ConnectionError, OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
        pass
    finally:
        writer.close()


async def _rule(
    deps: BrokerDeps, head, rawpath: str, query_string: str, reader: asyncio.StreamReader,
) -> tuple[Ruling, Route | None, Call | None]:
    # Match on the canonical path the daemon will receive (decoded, dot-resolved), not the raw target: otherwise a
    # percent-encoded "/" or ".." lets one route's path reach the daemon under another route's policy (S1). Case is kept,
    # since an honest task id may be mixed-case and the resolver must look the name up as the daemon holds it.
    try:
        segments, _ = canonical_segments(rawpath)
    except Ambiguous as exc:
        return _block(head.method, rawpath, RuleId("path.ambiguous"), 403, str(exc)[:120]), None, None
    cpath = "/" + "/".join(segments)
    hit = match(head.method, cpath)
    if hit is None:
        return _block(head.method, cpath, UNKNOWN_ROUTE, 403, cpath), None, None
    route, params = hit
    for key, value in params.items():
        if "%" in value:  # a residual percent means the segment was not fully decoded; '/' cannot survive the split
            return _block(head.method, cpath, RuleId("path.capture"), 403, f"{key}={value}"), route, None
    if head.chunked:
        return _block(head.method, cpath, RuleId("request.chunked"), 400, "Content-Length required"), route, None
    if head.upgrade and not route.stream:
        return _block(head.method, cpath, RuleId("request.upgrade"), 403, route.name), route, None
    query = parse_qs(query_string, keep_blank_values=True)
    if bad := [key for key in query if key not in QUERY_ALLOW.get(route.name, frozenset())]:
        return _block(head.method, cpath, RuleId("query.key"), 403, bad[0]), route, None
    length = head.body_length or 0
    if length > MAX_BODY:
        return _block(head.method, cpath, RuleId("request.too_large"), 413, str(length)), route, None
    body = await asyncio.wait_for(reader.readexactly(length), BODY_TIMEOUT_S) if length else b""
    if route.stream and _pipelined(reader):
        # Bytes written past this request's framing before the upgrade would be spliced to the daemon unjudged (S2).
        return _block(head.method, cpath, RuleId("request.pipelined"), 400, "bytes past the request framing"), route, None
    call = Call(route=route, method=head.method, path=cpath, query_string=query_string, params=params,
                query=query, body=body)
    return await decide(call, Deps(plan=deps.plan, resolver=deps.resolver)), route, call


def _pipelined(reader: asyncio.StreamReader) -> bool:
    """Whether the client reader holds bytes beyond the framing already consumed. A hijack splices the client straight to
    the daemon, so any such bytes must not ride along unjudged. No getattr default: a missing attribute raises rather
    than reporting an empty buffer, and assert_stream_buffer_attr catches the rename at startup (S2)."""
    return bool(getattr(reader, _BUFFER_ATTR))


def _block(method: str, path: str, rule: RuleId, status: int, detail: str) -> Ruling:
    return Ruling(BrokerEvent(method, path, "", "block", rule, ""), Refuse(rule, status, detail))


async def _execute(
    deps: BrokerDeps, verdict: Verdict, head, call: Call | None,
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
) -> None:
    """The total switch over the Verdict union. A Refuse writes an error and no daemon byte; the rest forward the
    client's original body verbatim, Redirect only after rewriting the request-target to the resolved id."""
    body = call.body if call is not None else b""
    match verdict:
        case Refuse(status=status, rule=rule):
            await _reply(writer, status, rule)
        case Pass():
            await _relay(deps, head, body, reader, writer, hijack=False)
        case Redirect(target=target):
            await _relay(deps, dataclasses.replace(head, path=target), body, reader, writer, hijack=False)
        case Hijack():
            if _pipelined(reader):  # bytes that arrived while the exec was being resolved: refuse before any daemon byte
                await _reply(writer, 400, "request.pipelined")
                return
            await _relay(deps, head, body, reader, writer, hijack=True)
        case _:
            assert_never(verdict)


async def _relay(
    deps: BrokerDeps, fwd_head, body: bytes, client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter,
    *, hijack: bool,
) -> None:
    try:
        up_reader, up_writer = await asyncio.open_unix_connection(str(deps.docker_socket))
    except OSError:
        await _reply(client_writer, 502, "docker.unreachable")
        return
    try:
        up_writer.write(serialize_head(fwd_head))
        if body:
            up_writer.write(body)
        await up_writer.drain()
        if hijack:
            await _splice(up_reader, up_writer, client_reader, client_writer)
        else:
            await pump(up_reader, client_writer)
    finally:
        up_writer.close()


async def _splice(up_reader, up_writer, client_reader, client_writer) -> None:
    """Both directions until EOF, no idle timeout: a read-only exec sits quiet between frames and the daemon's EOF ends
    it. When either side closes, cancel the other so the connection tears down cleanly."""
    up_to_client = asyncio.ensure_future(pump(up_reader, client_writer, idle_s=None))
    client_to_up = asyncio.ensure_future(pump(client_reader, up_writer, idle_s=None))
    try:
        await asyncio.wait({up_to_client, client_to_up}, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in (up_to_client, client_to_up):
            task.cancel()
        await asyncio.gather(up_to_client, client_to_up, return_exceptions=True)


async def _reply(writer: asyncio.StreamWriter, status: int, detail: str) -> None:
    phrase = HTTPStatus(status).phrase if status in tuple(HTTPStatus) else "Error"
    body = f'{{"message":"broker: {detail}"}}'.encode("utf-8")
    try:
        writer.write(
            f"HTTP/1.1 {status} {phrase}\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii") + body)
        await writer.drain()
    except (ConnectionError, OSError):
        pass


def supervise(args: argparse.Namespace) -> int:
    plan = load_plan(args.plan, args.digest)
    listen: Path = args.socket

    def on_gap(why: str) -> None:
        print(f"broker halting: {why}; docker access is revoked", file=sys.stderr, flush=True)
        listen.unlink(missing_ok=True)
        os._exit(3)

    try:
        asyncio.run(_run(args, plan, on_gap, listen))
    finally:
        listen.unlink(missing_ok=True)
    return 0


async def _run(args: argparse.Namespace, plan: BrokerPlan, on_gap: Callable[[str], None], listen: Path) -> None:
    assert_stream_buffer_attr()
    deps = BrokerDeps(
        plan=plan,
        resolver=Resolver(args.docker_socket),
        log=BrokerLog(EventClient(args.audit_socket), on_gap),
        docker_socket=args.docker_socket,
    )
    listen.parent.mkdir(parents=True, exist_ok=True)
    listen.unlink(missing_ok=True)
    server = await asyncio.start_unix_server(lambda r, w: serve_request(deps, r, w), str(listen))
    loop = asyncio.get_running_loop()
    stop = loop.create_future()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, lambda s=sig: stop.done() or stop.set_result(signal.Signals(s).name))
    print(f"broker serving {listen} -> {args.docker_socket}", file=sys.stderr, flush=True)
    async with server:
        why = await stop
    print(f"broker halted: operator signal {why}; docker access is revoked", file=sys.stderr, flush=True)


def health(args: argparse.Namespace) -> int:
    """Healthy means the broker is listening on the filtered socket and the audit writer answers."""
    async def check() -> None:
        _, writer = await asyncio.wait_for(asyncio.open_unix_connection(str(args.socket)), 1)
        writer.close()
        await EventClient(args.audit_socket, timeout_s=1).ping()
    try:
        asyncio.run(check())
    except (OSError, AuditUnavailable, asyncio.TimeoutError):
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="broker.service")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("supervise")
    s.add_argument("--plan", type=Path, required=True)
    s.add_argument("--digest", required=True)
    s.add_argument("--socket", type=Path, required=True)
    s.add_argument("--docker-socket", type=Path, required=True)
    s.add_argument("--audit-socket", type=Path, required=True)
    h = sub.add_parser("health")
    h.add_argument("--socket", type=Path, required=True)
    h.add_argument("--audit-socket", type=Path, required=True)
    args = ap.parse_args(argv)
    if args.cmd == "health":
        return health(args)
    try:
        return supervise(args)
    except BrokerPlanError as exc:
        print(f"refusing to start: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
