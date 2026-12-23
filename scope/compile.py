"""Manifest + resolved pins -> ScopePlan. Pure: the caller does the DNS lookups."""
from __future__ import annotations

from ipaddress import IPv4Network, IPv6Network
from urllib.parse import urlsplit

from manifest.load import LLM_URL, Manifest
from scope.model import Hostname, RuleId, TargetClass, parse_hostname
from scope.plan import NetSets, PinTable, PlanError, ScopePlan


def llm_endpoint(url: str) -> tuple[Hostname, int]:
    parts = urlsplit(url)
    try:
        return parse_hostname(parts.hostname or ""), parts.port or 443
    except ValueError as exc:
        raise PlanError(f"plumbing.llm_endpoint.url has no usable host: {url!r}") from exc


def required_hosts(m: Manifest) -> tuple[Hostname, ...]:
    """Every name that must be pinned before a plan exists. Deny hostnames are refused by name, so they need no pin."""
    names = [e for _, e in m.net_allow if isinstance(e, str)]
    names += [a.host for a in m.app]
    names += [h for _, h in m.osint]
    names.append(llm_endpoint(m.llm_url)[0])
    return tuple(dict.fromkeys(names))


def compile_plan(m: Manifest, pins: PinTable) -> ScopePlan:
    """Refuses (PlanError) IPv6 entries, an unpinned required host, a pin inside a deny network, and an app host
    that the network allowlist does not cover."""
    for _, entry in (*m.net_allow, *m.net_deny):
        if isinstance(entry, IPv6Network):
            raise PlanError(f"IPv6 is not supported: {entry}")
    for host in required_hosts(m):
        if not pins.get(host):
            raise PlanError(f"no pin for {host}")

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

    deny_nets = tuple((e, r) for r, e in m.net_deny if isinstance(e, IPv4Network))
    deny_hosts = {e: r for r, e in m.net_deny if isinstance(e, str)}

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
        ),
        app=app,
        deny_hosts=deny_hosts,
        host_rules=host_rules,
    )
