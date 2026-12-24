"""Names and shapes every decision is built from. No I/O."""
from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum
from ipaddress import IPv4Address
from typing import NewType

Hostname = NewType("Hostname", str)
Digest = NewType("Digest", str)
EngagementId = NewType("EngagementId", str)
Source = NewType("Source", str)

LOCAL = Source("local")

DEFAULT_HTTP_PORTS = frozenset({80, 443})

_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_ENGAGEMENT_ID = re.compile(r"^[a-z0-9-]{1,40}$")


def parse_hostname(text: str) -> Hostname:
    """Lowercase ASCII hostname, no port, no wildcard, not an IP literal."""
    name = text.strip().lower().rstrip(".")
    if not name or "*" in name or ":" in name or "/" in name:
        raise ValueError(f"not a plain hostname: {text!r}")
    try:
        name = name.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"not a valid hostname: {text!r}") from exc
    labels = name.split(".")
    if len(name) > 253 or not all(_LABEL.match(label) for label in labels):
        raise ValueError(f"not a valid hostname: {text!r}")
    if all(label.isdigit() for label in labels):
        raise ValueError(f"an IP literal is not a hostname: {text!r}")
    return Hostname(name)


def parse_digest(text: str) -> Digest:
    if not _DIGEST.match(text):
        raise ValueError(f"not a sha256:<64 hex> digest: {text!r}")
    return Digest(text)


_RESERVED_ENGAGEMENT_PREFIXES = ("worker", "egress", "task")


def parse_engagement_id(text: str) -> EngagementId:
    if not _ENGAGEMENT_ID.match(text):
        raise ValueError(f"engagement id must match [a-z0-9-]{{1,40}}: {text!r}")
    if text.startswith(_RESERVED_ENGAGEMENT_PREFIXES):
        raise ValueError(
            f"engagement id must not start with {_RESERVED_ENGAGEMENT_PREFIXES}: the runner force-removes "
            f"containers named for those, which could reach our own: {text!r}"
        )
    return EngagementId(text)


def parse_source(text: str) -> Source:
    if text == LOCAL:
        return LOCAL
    try:
        return Source(str(IPv4Address(text)))
    except ValueError as exc:
        raise ValueError(f"source must be `local` or an IPv4 address: {text!r}") from exc


def escape_pointer(token: str) -> str:
    return token.replace("~", "~0").replace("/", "~1")


@dataclass(frozen=True)
class RuleId:
    """A JSON pointer into the manifest, or a `builtin:`/`app:` id for a rule that is not a manifest line."""
    pointer: str

    def render(self) -> str:
        return self.pointer

    def child(self, *tokens: object) -> "RuleId":
        return RuleId(self.pointer + "".join(f"/{escape_pointer(str(t))}" for t in tokens))


PROXY_MARK = 0x41525458
DEFAULT_DROP = RuleId("builtin:default_drop")
NEVER_LIST = RuleId("builtin:never_list")
UDP_DROP = RuleId("builtin:udp_drop")
UNPARSEABLE = RuleId("builtin:unparseable")
NO_SNI = RuleId("builtin:no_sni")
HOST_SNI_MISMATCH = RuleId("builtin:host_sni_mismatch")
HOST_NOT_GOVERNED = RuleId("builtin:host_not_governed")
PATH_AMBIGUOUS = RuleId("builtin:path_ambiguous")
HTTP_MALFORMED = RuleId("builtin:http_malformed")
DNS_UNPINNED = RuleId("builtin:dns_unpinned")
AUDIT_UNAVAILABLE = RuleId("builtin:audit_unavailable")
TLS_INTERCEPT_FAILED = RuleId("app:tls_intercept_failed")


def pin_mismatch(host: Hostname) -> RuleId:
    return RuleId(f"builtin:pin_mismatch:{host}")


class Layer(StrEnum):
    NETWORK = "network"
    APP = "app"


class Verdict(StrEnum):
    ALLOW = "allow"
    BLOCK = "block"


class TargetClass(StrEnum):
    TARGET = "target"
    THIRD_PARTY = "third_party"


@dataclass(frozen=True)
class Decision:
    """One `scope.decision` event's fields."""
    destination: str
    target: TargetClass
    layer: Layer
    verdict: Verdict
    rule: RuleId
    source: Source = LOCAL

    def fields(self) -> dict[str, str]:
        return {
            "destination": self.destination,
            "target": self.target.value,
            "layer": self.layer.value,
            "verdict": self.verdict.value,
            "rule": self.rule.render(),
            "source": self.source,
        }


class ClientKind(StrEnum):
    TLS = "tls"
    HTTP = "http"
    GARBAGE = "garbage"


@dataclass(frozen=True)
class Mitm:
    """Terminate (TLS) or relay (plain) and decide per request. `host` is None for plain HTTP: Host arrives per request."""
    host: Hostname | None
    port: int
    tls: bool


@dataclass(frozen=True)
class Splice:
    decision: Decision


@dataclass(frozen=True)
class Refuse:
    decision: Decision


FlowVerdict = Mitm | Splice | Refuse


@dataclass(frozen=True)
class AppRule:
    """One `scope.app` entry. `index` is its position, kept so every verdict can name its manifest line."""
    index: int
    host: Hostname
    ports: frozenset[int]
    path_deny: tuple[str, ...]
    method_deny: tuple[str, ...]


def dest_flow(ip: IPv4Address, port: int, proto: str = "tcp") -> str:
    return f"{ip}:{port}/{proto}"
