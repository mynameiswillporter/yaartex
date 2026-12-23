"""One accepted connection: find its original destination, peek what it is, apply the plan's flow verdict."""
from __future__ import annotations

import asyncio
import logging
import socket
import ssl
import struct
from dataclasses import dataclass, replace
from ipaddress import IPv4Address, IPv4Network
from typing import Callable, Mapping, Sequence

from audit.client import AuditUnavailable
from proxy import http1
from proxy.decisions import DecisionLog
from proxy.tls import MAX_PEEK, classify
from scope.model import (
    LOCAL, PROXY_MARK, Decision, Hostname, Layer, Mitm, Refuse, Source, Splice, TLS_INTERCEPT_FAILED, TargetClass, Verdict,
    parse_source,
)
from scope.never import containing
from scope.plan import ScopePlan

logger = logging.getLogger(__name__)

SO_ORIGINAL_DST = 80
PEEK_TIMEOUT_S = 5.0
HANDSHAKE_TIMEOUT_S = 10.0
LIMIT = 2 * http1.MAX_HEAD


@dataclass
class FlowDeps:
    plan: ScopePlan
    log: DecisionLog
    original_dst: Callable[[socket.socket], tuple[IPv4Address, int]]
    connect: http1.Connect
    leaves: Mapping[Hostname, ssl.SSLContext]


def netfilter_original_dst(sock: socket.socket) -> tuple[IPv4Address, int]:
    """Infra only: reads the pre-REDIRECT destination from conntrack."""
    raw = sock.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
    port, addr = struct.unpack_from("!2xH4s", raw)
    return IPv4Address(addr), port


def mark_socket(sock: socket.socket) -> None:
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, PROXY_MARK)


def make_connect(upstream_tls: ssl.SSLContext, never: Sequence[IPv4Network] = (), *, mark: bool) -> http1.Connect:
    async def connect(ip, port, server_name, tls):
        if containing(ip, never) is not None:
            raise PermissionError(f"{ip} is on the never-list")
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            if mark:
                mark_socket(sock)
            sock.setblocking(False)
            await asyncio.get_running_loop().sock_connect(sock, (str(ip), port))
            return await asyncio.open_connection(
                sock=sock, ssl=upstream_tls if tls else None, server_hostname=server_name if tls else None, limit=LIMIT
            )
        except BaseException:
            sock.close()
            raise
    return connect


async def peek(sock: socket.socket):
    """Classify the first bytes without consuming them."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + PEEK_TIMEOUT_S
    while loop.time() < deadline:
        try:
            data = sock.recv(MAX_PEEK, socket.MSG_PEEK)
        except BlockingIOError:
            data = None
        if data == b"":
            return None
        result = classify(data) if data else None
        if result is not None:
            return result
        await asyncio.sleep(0.005)
    return None


async def serve_flow(deps: FlowDeps, conn: socket.socket, source: Source = LOCAL) -> None:
    conn.setblocking(False)
    deps = replace(deps, log=deps.log.for_source(source))
    try:
        ip, port = deps.original_dst(conn)
        peeked = await peek(conn)
        if peeked is None:
            conn.close()
            return
        kind, sni = peeked
        verdict = deps.plan.flow_verdict(ip, port, kind, sni)
        if isinstance(verdict, Refuse):
            await _record_then(deps, verdict.decision, conn, relay=None)
        elif isinstance(verdict, Splice):
            await _record_then(deps, verdict.decision, conn, relay=lambda: _splice(deps, conn, ip, port))
        elif isinstance(verdict, Mitm):
            await _mitm(deps, conn, verdict, ip, port)
    except (OSError, asyncio.TimeoutError):
        conn.close()
    except Exception:
        logger.exception("flow failed")
        conn.close()


async def _record_then(deps: FlowDeps, d: Decision, conn: socket.socket, relay) -> None:
    try:
        await deps.log.record(d)
    except AuditUnavailable:
        conn.close()
        return
    if relay is None or d.verdict is Verdict.BLOCK:
        conn.close()
        return
    await relay()


async def _splice(deps: FlowDeps, conn: socket.socket, ip: IPv4Address, port: int) -> None:
    client_r, client_w = await asyncio.open_connection(sock=conn, limit=LIMIT)
    try:
        up_r, up_w = await deps.connect(ip, port, None, False)
    except OSError:
        client_w.close()
        return
    try:
        done, pending = await asyncio.wait(
            {asyncio.ensure_future(http1.pump(client_r, up_w)), asyncio.ensure_future(http1.pump(up_r, client_w))},
            return_when=asyncio.FIRST_COMPLETED,
        )
        for task in pending:
            task.cancel()
        await asyncio.gather(*done, *pending, return_exceptions=True)
    finally:
        client_w.close()
        up_w.close()


async def _accepted_streams(conn: socket.socket, ctx: ssl.SSLContext | None):
    """Streams over an accepted socket, terminating TLS first when given a server context."""
    loop = asyncio.get_running_loop()
    reader = asyncio.StreamReader(limit=LIMIT)
    protocol = asyncio.StreamReaderProtocol(reader)
    transport, _ = await loop.connect_accepted_socket(
        lambda: protocol, conn, ssl=ctx, ssl_handshake_timeout=HANDSHAKE_TIMEOUT_S if ctx else None
    )
    return reader, asyncio.StreamWriter(transport, protocol, reader, loop)


async def _mitm(deps: FlowDeps, conn: socket.socket, v: Mitm, ip: IPv4Address, port: int) -> None:
    ctx = None
    if v.tls:
        assert v.host is not None
        ctx = deps.leaves.get(v.host)
    try:
        if v.tls and ctx is None:
            raise ssl.SSLError(f"no leaf certificate for {v.host}")
        reader, writer = await _accepted_streams(conn, ctx)
    except (ssl.SSLError, ConnectionError, OSError, asyncio.TimeoutError) as exc:
        logger.info("tls intercept failed for %s: %r", v.host, exc)
        await deps.log.record_after_the_fact(
            Decision(f"{v.host}:{port}", TargetClass.TARGET, Layer.APP, Verdict.BLOCK, TLS_INTERCEPT_FAILED)
        )
        conn.close()
        return
    await http1.serve_request(deps.plan, deps.log, deps.connect, reader, writer, (ip, port), v.host)


async def serve(deps: FlowDeps, host: str, port: int, *, attribute_peer: bool = False) -> asyncio.AbstractServer:
    """Accept on a plain TCP socket and hand each connection to serve_flow. With `attribute_peer` the listener faces the
    task proxies' network and every decision on a connection names the peer's address; otherwise the flow is the gate
    namespace's own and the source is `local`."""
    loop = asyncio.get_running_loop()
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((host, port))
    listener.listen(512)
    listener.setblocking(False)

    async def accept_loop() -> None:
        while True:
            try:
                conn, _ = await loop.sock_accept(listener)
            except OSError:
                await asyncio.sleep(0.1)
                continue
            try:
                source = parse_source(conn.getpeername()[0]) if attribute_peer else LOCAL
            except (OSError, ValueError):
                conn.close()
                continue
            asyncio.ensure_future(serve_flow(deps, conn, source))

    return _Acceptor(listener, asyncio.ensure_future(accept_loop()))


class _Acceptor:
    def __init__(self, listener: socket.socket, task: asyncio.Future) -> None:
        self.listener, self.task = listener, task

    @property
    def port(self) -> int:
        return self.listener.getsockname()[1]

    def close(self) -> None:
        self.task.cancel()
        self.listener.close()
