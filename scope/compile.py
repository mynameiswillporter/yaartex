"""Manifest + resolved pins -> ScopePlan. Pure: the caller does the DNS lookups."""
from __future__ import annotations

from ipaddress import IPv4Network, IPv6Network
from typing import Sequence
from urllib.parse import urlsplit

from manifest.load import LLM_URL, Manifest
from scope.model import Hostname, RuleId, TargetClass, parse_hostname
from scope.never import NEVER_NETS, containing, overlapping
from scope.plan import NetSets, PinTable, PlanError, ScopePlan


def llm_endpoint(url: str) -> tuple[Hostname, int]:
    parts = urlsplit(url)
    try:
        return parse_hostname(parts.hostname or ""), parts.port or 443
    except ValueError as exc:
        raise PlanError(f"plumbing.llm_endpoint.url has no usable host: {url!r}") from exc


def required_hosts(m: Manifest) -> tuple[Hostname, ...]:
    """Every name that must be pinned before a plan exists."""
    names = [e for _, e in m.net_allow if isinstance(e, str)]
    names += [a.host for a in m.app]
    names += [h for _, h in m.osint]
    names.append(llm_endpoint(m.llm_url)[0])
    return tuple(dict.fromkeys(names))


def denied_hosts(m: Manifest) -> tuple[Hostname, ...]:
    """Deny hostnames. They are pinned when resolvable so the deny also holds at the IP layer; one that does not
    resolve is refused by name only."""
    return tuple(dict.fromkeys(e for _, e in m.net_deny if isinstance(e, str)))


def unscoped_target_space(plan: ScopePlan) -> tuple[str, ...]:
    """Allowed target networks that are more than an app host's pinned address. Path and method scope bind only the app
    hosts on their governed ports, so everything here is allowed and logged at the network layer and nothing more."""
    app_ips = {ip for rule in plan.app.values() for ip in plan.pins[rule.host]}
    return tuple(
        str(net) for net, _, target in plan.nets.allow
        if target is TargetClass.TARGET and not (net.prefixlen == 32 and net.network_address in app_ips)
    )


def compile_plan(
    m: Manifest, pins: PinTable, reserved: Sequence[IPv4Network] = (), *, never: Sequence[IPv4Network] = NEVER_NETS
) -> ScopePlan:
    """Refuses (PlanError) IPv6 entries, an unpinned required host, a pin or allow entry on the never-list or in
    `reserved` (the engagement's own egress subnet), a pin inside a deny network, and an app host that the network
    allowlist does not cover. A deny hostname's pinned addresses become deny networks, except an address an app host
    shares: there the proxy refuses the name by Host and SNI."""
    never = (*never, *reserved)
    for _, entry in (*m.net_allow, *m.net_deny):
        if isinstance(entry, IPv6Network):
            raise PlanError(f"IPv6 is not supported: {entry}")
    for host in required_hosts(m):
        if not pins.get(host):
            raise PlanError(f"no pin for {host}")
        for ip in pins[host]:
            if hit := containing(ip, never):
                raise PlanError(f"pin {ip} for {host} lies inside {hit}, which no scope may reach")
    for rule, entry in m.net_allow:
        if isinstance(entry, IPv4Network) and (hit := overlapping(entry, never)):
            raise PlanError(f"{rule.pointer}: {entry} overlaps {hit}, which no scope may reach")

    allow_nets: list[tuple[IPv4Network, RuleId, TargetClass]] = []
    host_rules: dict[Hostname, tuple[RuleId, TargetClass]] = {}
    for rule, entry in m.net_allow:
        if isinstance(entry, IPv4Network):
            allow_nets.append((entry, rule, TargetClass.TARGET))
        else:
            host_rules.setdefault(entry, (rule, TargetClass.TARGET))
    for rule, host in m.osint:
        host_rules.setdefault(host, (rule, TargetClass.THIRD_PARTY))
    host_rules.setdefault(llm_endpoint(m.llm_url)[0], (LLM_URL, TargetClass.THIRD_PARTY))

    deny_nets = [(e, r) for r, e in m.net_deny if isinstance(e, IPv4Network)]
    deny_hosts = {e: r for r, e in m.net_deny if isinstance(e, str)}
    app_ips = {ip for rule in m.app for ip in pins[rule.host]}
    for host, rule in deny_hosts.items():
        deny_nets += [
            (IPv4Network(f"{ip}/32"), rule) for ip in sorted(pins.get(host, ())) if ip not in app_ips
        ]
    deny_nets = tuple(deny_nets)

    cidrs = [net for net, _, _ in allow_nets]
    app = {}
    for rule in m.app:
        if rule.host in deny_hosts:
            raise PlanError(f"app host {rule.host} is denied by {deny_hosts[rule.host].pointer}")
        covered = rule.host in host_rules or all(any(ip in net for net in cidrs) for ip in pins[rule.host])
        if not covered:
            raise PlanError(f"app host {rule.host} is not covered by scope.network.allow")
        app[rule.host] = rule
        host_rules.setdefault(rule.host, (RuleId(f"/scope/app/{rule.index}"), TargetClass.TARGET))

    for host, (rule, target) in host_rules.items():
        if host in deny_hosts:
            raise PlanError(f"{host} is both allowed ({rule.pointer}) and denied ({deny_hosts[host].pointer})")
        for ip in pins[host]:
            if any(ip in net for net, _ in deny_nets):
                raise PlanError(f"pin {ip} for {host} lies inside a deny network")
            allow_nets.append((IPv4Network(f"{ip}/32"), rule, target))

    governed = {(ip, port) for rule in m.app for ip in pins[rule.host] for port in rule.ports}

    return ScopePlan(
        manifest_digest=m.digest,
        time_box=m.time_box,
        pins={h: frozenset(pins[h]) for h in sorted(pins) if h in host_rules},
        nets=NetSets(
            allow=tuple(sorted(allow_nets, key=lambda t: (t[0].network_address, t[0].prefixlen, t[1].pointer))),
            deny=deny_nets,
            governed=frozenset(governed),
            never=tuple(never),
        ),
        app=app,
        deny_hosts=deny_hosts,
        host_rules=host_rules,
    )
