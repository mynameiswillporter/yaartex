"""Strict HTTP/1.1 request handling with no HTTP library: parse one request head, decide, forward exactly one request.

The framing rules close the request-smuggling gaps a scope proxy can't afford: a head that two parsers could read two
ways is refused, never repaired. Every connection carries one request (`Connection: close` both ways), and the proxy
forwards only the bytes the request's own framing covers, so a pipelined second request never reaches the target.
"""
from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass
from ipaddress import IPv4Address
from typing import Awaitable, Callable
from urllib.parse import unquote_plus

from audit.client import AuditUnavailable
from proxy.decisions import DecisionLog
from scope.model import (
    Decision, HOST_NOT_GOVERNED, HOST_SNI_MISMATCH, HTTP_MALFORMED, Hostname, Layer, TargetClass, Verdict,
    parse_hostname,
)
from scope.paths import forward_target
from scope.plan import ScopePlan

MAX_HEAD = 16 * 1024
MAX_HEADERS = 100
IDLE_S = 30.0
_TOKEN = re.compile(rb"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_OVERRIDE_HEADERS = ("x-http-method-override", "x-http-method", "x-method-override")
_OVERRIDE_QUERY_KEYS = frozenset({"_method", "_http_method"})
MAX_TRAILER_LINES = 32
_STRIPPED = {"connection", "proxy-connection", "keep-alive"}

Connect = Callable[[IPv4Address, int, "Hostname | None", bool], Awaitable[tuple[asyncio.StreamReader, asyncio.StreamWriter]]]


class Malformed(Exception):
    """The head has no single reading, or uses a feature the proxy refuses (CONNECT, Upgrade, ambiguous framing)."""


@dataclass(frozen=True)
class RequestHead:
    method: str
    path: str
    host: Hostname
    host_port: int | None
    headers: tuple[tuple[str, str], ...]
    body_length: int | None
    chunked: bool
    override_methods: tuple[str, ...]
    upgrade: bool = False


def parse_head(raw: bytes, *, allow_upgrade: bool = False) -> RequestHead:
    if not raw.endswith(b"\r\n\r\n"):
        raise Malformed("head not terminated by CRLFCRLF")
    if raw.count(b"\n") != raw.count(b"\r\n") or raw.count(b"\r") != raw.count(b"\r\n"):
        raise Malformed("bare CR or LF")
    if b"\x00" in raw:
        raise Malformed("NUL in head")
    lines = raw[:-4].split(b"\r\n")
    method, target, version = _request_line(lines[0])
    if len(lines) - 1 > MAX_HEADERS:
        raise Malformed("too many headers")
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if line[:1] in (b" ", b"\t"):
            raise Malformed("obsolete line folding")
        name, sep, value = line.partition(b":")
        if not sep or not _TOKEN.match(name):
            raise Malformed("bad header line")
        if any(b < 0x20 and b != 0x09 or b == 0x7F for b in value):
            raise Malformed("control character in header value")
        headers.append((name.decode("ascii"), value.strip(b" \t").decode("latin-1")))

    named: dict[str, list[str]] = {}
    for name, value in headers:
        named.setdefault(name.lower(), []).append(value)
    upgrade = "upgrade" in named
    if upgrade and not allow_upgrade:
        raise Malformed("Upgrade is refused")
    hosts = named.get("host", [])
    if len(hosts) != 1 or not hosts[0]:
        raise Malformed("exactly one non-empty Host header is required")
    host, host_port = _host(hosts[0])

    length, chunked = _framing(named)
    path = _origin_path(target, hosts[0])
    overrides = tuple(
        part.strip()
        for v in (*(v for h in _OVERRIDE_HEADERS for v in named.get(h, ())), *_query_overrides(path))
        for part in v.split(",")
        if part.strip()
    )
    return RequestHead(method, path, host, host_port, tuple(headers), length, chunked, overrides, upgrade)


def _query_overrides(target: str) -> list[str]:
    """Values of the query keys that common frameworks read as the method. Best effort: it names the usual ones."""
    values = []
    for pair in re.split(r"[&;]", target.partition("?")[2]):
        key, _, value = pair.partition("=")
        if unquote_plus(key).casefold() in _OVERRIDE_QUERY_KEYS:
            values.append(unquote_plus(value))
    return values


def _request_line(line: bytes) -> tuple[str, str, str]:
    parts = line.split(b" ")
    if len(parts) != 3:
        raise Malformed("request line must be METHOD SP target SP version")
    method, target, version = parts
    if not _TOKEN.match(method):
        raise Malformed("bad method")
    if method == b"CONNECT":
        raise Malformed("CONNECT is refused")
    if version != b"HTTP/1.1":
        raise Malformed("only HTTP/1.1")
    if not target or any(b <= 0x20 or b >= 0x7F for b in target):
        raise Malformed("bad request target")
    return method.decode("ascii"), target.decode("ascii"), version.decode("ascii")


def _host(value: str) -> tuple[Hostname, int | None]:
    name, _, port = value.rpartition(":") if ":" in value else (value, "", "")
    if ":" in value and not port.isdigit():
        raise Malformed("bad Host port")
    try:
        return parse_hostname(name), int(port) if port else None
    except ValueError as exc:
        raise Malformed(f"bad Host: {exc}") from exc


def _origin_path(target: str, host_header: str) -> str:
    """Origin-form passes through. Absolute-form is accepted only when its authority equals Host."""
    if target.startswith("/"):
        return target
    m = re.match(r"^https?://([^/?#]+)(.*)$", target, re.IGNORECASE)
    if not m or m.group(1).lower() != host_header.lower():
        raise Malformed("absolute-form target does not match Host, or target is not origin-form")
    rest = m.group(2)
    return "/" + rest if not rest or rest[0] in "?#" else rest


def _framing(named: dict[str, list[str]]) -> tuple[int | None, bool]:
    lengths, encodings = named.get("content-length", []), named.get("transfer-encoding", [])
    if lengths and encodings:
        raise Malformed("both Content-Length and Transfer-Encoding")
    if encodings:
        if len(encodings) != 1 or encodings[0].lower() != "chunked":
            raise Malformed("Transfer-Encoding must be exactly 'chunked', once")
        return None, True
    if lengths:
        if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,15}", lengths[0]):
            raise Malformed("Content-Length must appear once and be digits")
        return int(lengths[0]), False
    return 0, False


async def read_head(reader: asyncio.StreamReader) -> bytes:
    """Read up to the blank line. Reads by line so a bare-LF head ends the read instead of stalling it."""
    raw = bytearray()
    while True:
        try:
            line = await asyncio.wait_for(reader.readline(), IDLE_S)
        except ValueError as exc:
            raise Malformed("head line too large") from exc
        if not line:
            raise Malformed("connection closed inside the head")
        raw += line
        if len(raw) > MAX_HEAD:
            raise Malformed("head too large")
        if line in (b"\r\n", b"\n"):
            return bytes(raw)


def serialize_head(head: RequestHead) -> bytes:
    out = [f"{head.method} {forward_target(head.path)} HTTP/1.1".encode("ascii")]
    out += [f"{n}: {v}".encode("latin-1") for n, v in head.headers if n.lower() not in _STRIPPED]
    out.append(b"Connection: Upgrade" if head.upgrade else b"Connection: close")
    return b"\r\n".join(out) + b"\r\n\r\n"


async def forward_body(head: RequestHead, src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
    """Copy exactly the bytes the request's framing covers, then stop."""
    if head.chunked:
        while True:
            line = await asyncio.wait_for(src.readuntil(b"\r\n"), IDLE_S)
            if not re.fullmatch(rb"[0-9a-fA-F]{1,8}\r\n", line):
                raise Malformed("bad chunk size line")
            dst.write(line)
            size = int(line[:-2], 16)
            if size == 0:
                break
            await _copy(src, dst, size)
            if await src.readexactly(2) != b"\r\n":
                raise Malformed("chunk not terminated")
            dst.write(b"\r\n")
        await _drop_trailers(src)
        dst.write(b"\r\n")
    else:
        await _copy(src, dst, head.body_length or 0)
    await dst.drain()


async def _drop_trailers(src: asyncio.StreamReader) -> None:
    """Read the trailer section to its blank line and forward none of it. A trailer is a second place for bytes the
    upstream could parse as another request, and nothing downstream needs one."""
    for _ in range(MAX_TRAILER_LINES):
        line = await asyncio.wait_for(src.readuntil(b"\r\n"), IDLE_S)
        if line == b"\r\n":
            return
        name, sep, value = line[:-2].partition(b":")
        if len(line) > MAX_HEAD or not sep or not _TOKEN.match(name) or re.search(rb"[\x00-\x08\x0a-\x1f\x7f]", value):
            raise Malformed("malformed trailer")
    raise Malformed("too many trailers")


async def _copy(src: asyncio.StreamReader, dst: asyncio.StreamWriter, count: int) -> None:
    while count:
        chunk = await asyncio.wait_for(src.read(min(count, 65536)), IDLE_S)
        if not chunk:
            raise Malformed("connection closed inside the body")
        dst.write(chunk)
        count -= len(chunk)
        await dst.drain()


async def pump(src: asyncio.StreamReader, dst: asyncio.StreamWriter, idle_s: float | None = IDLE_S) -> None:
    """Raw copy until EOF. The upstream was told Connection: close, so its EOF ends the response. idle_s None lifts the
    idle timeout for a hijacked stream that may sit quiet between frames with no framing to say the exchange is over."""
    while True:
        read = src.read(65536)
        chunk = await (read if idle_s is None else asyncio.wait_for(read, idle_s))
        if not chunk:
            break
        dst.write(chunk)
        await dst.drain()


async def _reply(writer: asyncio.StreamWriter, status: str) -> None:
    try:
        writer.write(f"HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode("ascii"))
        await writer.drain()
    except (ConnectionError, OSError):
        pass


async def serve_request(
    plan: ScopePlan,
    log: DecisionLog,
    connect: Connect,
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    dst: tuple[IPv4Address, int],
    sni: Hostname | None,
) -> None:
    """Decide one request and forward it. Nothing reaches the target before the decision has a seq."""
    ip, port = dst
    try:
        try:
            head = parse_head(await read_head(reader))
        except Malformed:
            await _refuse(log, writer, Decision(f"{ip}:{port} <malformed>", TargetClass.TARGET, Layer.APP,
                                                 Verdict.BLOCK, HTTP_MALFORMED), "400 Bad Request")
            return
        decision = _decide(plan, head, ip, port, sni)
        try:
            await log.record(decision)
        except AuditUnavailable:
            await _reply(writer, "503 Service Unavailable")
            return
        if decision.verdict is Verdict.BLOCK:
            await _reply(writer, "403 Forbidden")
            return
        await _forward(head, connect, reader, writer, ip, port, sni)
    except (Malformed, ConnectionError, OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
        pass
    finally:
        writer.close()


def _decide(plan: ScopePlan, head: RequestHead, ip: IPv4Address, port: int, sni: Hostname | None) -> Decision:
    def block(rule) -> Decision:
        cls = TargetClass.TARGET if head.host in plan.app or head.host in plan.deny_hosts else TargetClass.THIRD_PARTY
        return Decision(f"{head.host}:{port} {head.method} -", cls, Layer.APP, Verdict.BLOCK, rule)

    if sni is not None and head.host != sni:
        return block(HOST_SNI_MISMATCH)
    if head.host_port is not None and head.host_port != port:
        return block(HOST_NOT_GOVERNED)
    return plan.request_verdict(
        head.host, port, head.method, head.path, dst_ip=ip, override_methods=head.override_methods
    )


async def _refuse(log: DecisionLog, writer: asyncio.StreamWriter, d: Decision, status: str) -> None:
    try:
        await log.record(d)
    except AuditUnavailable:
        status = "503 Service Unavailable"
    await _reply(writer, status)


async def _forward(
    head: RequestHead, connect: Connect, reader, writer, ip: IPv4Address, port: int, sni: Hostname | None
) -> None:
    try:
        up_reader, up_writer = await connect(ip, port, sni, sni is not None)
    except OSError:
        await _reply(writer, "502 Bad Gateway")
        return
    try:
        up_writer.write(serialize_head(head))
        await up_writer.drain()
        body = asyncio.ensure_future(forward_body(head, reader, up_writer))
        response = asyncio.ensure_future(pump(up_reader, writer))
        try:
            done, _ = await asyncio.wait({body, response}, return_when=asyncio.FIRST_COMPLETED)
            if body in done:
                body.result()
                await response
        finally:
            for task in (body, response):
                task.cancel()
            await asyncio.gather(body, response, return_exceptions=True)
    finally:
        up_writer.close()
