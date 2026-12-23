"""ClientHello peek and TLS contexts. The peek never consumes bytes, so a spliced flow reaches the target untouched."""
from __future__ import annotations

import re
import ssl
from pathlib import Path

from scope.model import ClientKind, Hostname, parse_hostname

_HTTP_START = re.compile(rb"^[A-Z]{3,10} ")
MAX_PEEK = 16384 + 5


def classify(data: bytes) -> tuple[ClientKind, Hostname | None] | None:
    """What the first bytes of a flow are. None means more bytes are needed."""
    if not data:
        return None
    if data[0] == 0x16:
        return _client_hello(data)
    if _HTTP_START.match(data):
        return ClientKind.HTTP, None
    if len(data) < 11 and re.fullmatch(rb"[A-Z]{1,10}", data):
        return None
    return ClientKind.GARBAGE, None


def _client_hello(data: bytes) -> tuple[ClientKind, Hostname | None] | None:
    if len(data) < 5:
        return None
    record_len = int.from_bytes(data[3:5], "big")
    if data[1] != 3 or record_len > MAX_PEEK - 5:
        return ClientKind.GARBAGE, None
    if len(data) < 5 + record_len:
        return None
    body = data[5 : 5 + record_len]
    try:
        return ClientKind.TLS, _sni(body)
    except (IndexError, ValueError):
        return ClientKind.GARBAGE, None


def _sni(body: bytes) -> Hostname | None:
    if body[0] != 1:
        raise ValueError("not a ClientHello")
    pos = 4 + 2 + 32
    pos += 1 + body[pos]
    pos += 2 + int.from_bytes(body[pos : pos + 2], "big")
    pos += 1 + body[pos]
    ext_end = pos + 2 + int.from_bytes(body[pos : pos + 2], "big")
    pos += 2
    while pos + 4 <= ext_end:
        ext_type = int.from_bytes(body[pos : pos + 2], "big")
        ext_len = int.from_bytes(body[pos + 2 : pos + 4], "big")
        ext = body[pos + 4 : pos + 4 + ext_len]
        pos += 4 + ext_len
        if ext_type == 0:
            names = ext[2 : 2 + int.from_bytes(ext[:2], "big")]
            i = 0
            while i + 3 <= len(names):
                kind, n = names[i], int.from_bytes(names[i + 1 : i + 3], "big")
                if kind == 0:
                    try:
                        return parse_hostname(names[i + 3 : i + 3 + n].decode("ascii"))
                    except (ValueError, UnicodeDecodeError):
                        return None
                i += 3 + n
    return None


def server_context(cert: Path, key: Path) -> ssl.SSLContext:
    """Inward leg: HTTP/1.1 only, so no HTTP/2 parser sits inside the trust boundary."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    ctx.set_alpn_protocols(["http/1.1"])
    return ctx


def upstream_context(extra_ca: Path | None = None) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if extra_ca is not None:
        ctx.load_verify_locations(extra_ca)
    ctx.set_alpn_protocols(["http/1.1"])
    return ctx


def load_leaves(leaf_dir: Path, hosts: list[Hostname]) -> dict[Hostname, ssl.SSLContext]:
    return {h: server_context(leaf_dir / f"{h}.crt", leaf_dir / f"{h}.key") for h in hosts}
