"""The one boundary parse: a validated manifest dict becomes trusted types. Nothing downstream touches raw dicts."""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from ipaddress import IPv4Network, IPv6Network, ip_network
from pathlib import Path
from typing import Mapping

from manifest import validate
from scope.model import (
    AppRule, DEFAULT_HTTP_PORTS, Digest, EngagementId, Hostname, RuleId, parse_engagement_id, parse_hostname,
)
from scope.paths import compile_pattern

NetEntry = IPv4Network | IPv6Network | Hostname

_METHOD_TOKEN = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")

NET_ALLOW = RuleId("/scope/network/allow")
NET_DENY = RuleId("/scope/network/deny")
OSINT = RuleId("/scope/osint_sources")
LLM_URL = RuleId("/plumbing/llm_endpoint/url")


class ManifestInvalid(ValueError):
    def __init__(self, errors: list[str]) -> None:
        super().__init__("; ".join(errors))
        self.errors = errors


@dataclass(frozen=True)
class Manifest:
    digest: Digest
    engagement_id: EngagementId
    time_box: tuple[datetime, datetime]
    net_allow: tuple[tuple[RuleId, NetEntry], ...]
    net_deny: tuple[tuple[RuleId, NetEntry], ...]
    app: tuple[AppRule, ...]
    osint: tuple[tuple[RuleId, Hostname], ...]
    noise_ceiling: int
    image: str
    llm_url: str
    audit_sink: str
    wall_clock_h: float
    raw: Mapping[str, object]


def load(path: str | Path) -> Manifest:
    return parse(validate.load_manifest(path))


def parse(raw: object) -> Manifest:
    errors = validate.validate(raw)
    if errors:
        raise ManifestInvalid(errors)
    assert isinstance(raw, dict)
    problems: list[str] = []

    def guarded(where: str, fn, *args):
        try:
            return fn(*args)
        except ValueError as exc:
            problems.append(f"{where}: {exc}")

    eng = raw["engagement"]
    scope = raw["scope"]
    engagement_id = guarded("$.engagement.id", parse_engagement_id, eng["id"])
    start, end = (datetime.fromisoformat(eng["time_box"][k]) for k in ("start", "end"))

    net_allow = tuple(
        (NET_ALLOW.child(i), e)
        for i, item in enumerate(scope["network"]["allow"])
        if (e := guarded(f"$.scope.network.allow[{i}]", _net_entry, item)) is not None
    )
    net_deny = tuple(
        (NET_DENY.child(i), e)
        for i, item in enumerate(scope["network"]["deny"])
        if (e := guarded(f"$.scope.network.deny[{i}]", _net_entry, item)) is not None
    )
    apps = tuple(
        a for i, entry in enumerate(scope["app"])
        if (a := guarded(f"$.scope.app[{i}]", _app_rule, i, entry)) is not None
    )
    hosts = [a.host for a in apps]
    if len(set(hosts)) != len(hosts):
        problems.append("$.scope.app: a host may appear in only one rule")
    osint = tuple(
        (OSINT.child(key, i), h)
        for key, items in scope["osint_sources"].items()
        for i, item in enumerate(items)
        if (h := guarded(f"$.scope.osint_sources.{key}[{i}]", parse_hostname, item)) is not None
    )
    if problems:
        raise ManifestInvalid(problems)

    plumbing = raw["plumbing"]
    return Manifest(
        digest=Digest(validate.manifest_digest(raw)),
        engagement_id=engagement_id,
        time_box=(start, end),
        net_allow=net_allow,
        net_deny=net_deny,
        app=apps,
        osint=osint,
        noise_ceiling=raw["intensity"]["noise_ceiling"],
        image=plumbing["artex_image"],
        llm_url=plumbing["llm_endpoint"]["url"],
        audit_sink=plumbing["audit_sink"],
        wall_clock_h=plumbing["budgets"]["wall_clock_h"],
        raw=raw,
    )


def unenforced_limits(m: Manifest) -> tuple[str, ...]:
    """The declared limits that nothing enforces. 0 declares none."""
    budgets = m.raw["plumbing"]["budgets"]
    declared = (("plumbing.budgets.tokens", budgets["tokens"]), ("plumbing.budgets.spend_usd", budgets["spend_usd"]),
                ("intensity.noise_ceiling", m.noise_ceiling))
    return tuple(f"{name}={value}" for name, value in declared if value)


def _net_entry(text: str) -> NetEntry:
    try:
        return ip_network(text, strict=True)
    except ValueError:
        return parse_hostname(text)


def _app_rule(index: int, entry: dict) -> AppRule:
    name, _, port = entry["host"].partition(":")
    ports = DEFAULT_HTTP_PORTS
    if port:
        if not port.isdigit() or not 0 < int(port) < 65536:
            raise ValueError(f"bad port in host {entry['host']!r}")
        ports = frozenset({int(port)})
    methods = tuple(m.upper() for m in entry["method_deny"])
    for m in methods:
        if not _METHOD_TOKEN.match(m):
            raise ValueError(f"method_deny {m!r} is not an HTTP token")
    for pattern in entry["path_deny"]:
        compile_pattern(pattern)
    return AppRule(index, parse_hostname(name), ports, tuple(entry["path_deny"]), methods)
