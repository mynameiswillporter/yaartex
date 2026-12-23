"""ScopePlan: the compiled manifest plus the three decision points the proxy and `scope explain` share."""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from ipaddress import IPv4Address, IPv4Network
from typing import Mapping, Sequence

from scope.model import (
    AppRule, ClientKind, Decision, DEFAULT_DROP, DNS_UNPINNED, FlowVerdict, HOST_NOT_GOVERNED, Hostname,
    Layer, Mitm, NEVER_LIST, NO_SNI, PATH_AMBIGUOUS, RuleId, Splice, Refuse, TargetClass, UNPARSEABLE, Verdict,
    dest_flow, parse_digest, pin_mismatch, Digest,
)
from scope.never import containing
from scope.paths import Ambiguous, normalize_path, path_matches

WIRE_VERSION = 2

PinTable = Mapping[Hostname, frozenset[IPv4Address]]


class PlanError(ValueError):
    """The manifest cannot be compiled into a plan that holds. Provisioning stops here."""


@dataclass(frozen=True)
class NetSets:
    """The one derivation the nft ruleset and the proxy both use."""
    allow: tuple[tuple[IPv4Network, RuleId, TargetClass], ...]
    deny: tuple[tuple[IPv4Network, RuleId], ...]
    governed: frozenset[tuple[IPv4Address, int]]
    never: tuple[IPv4Network, ...]


@dataclass(frozen=True)
class ScopePlan:
    manifest_digest: Digest
    time_box: tuple[datetime, datetime]
    pins: PinTable
    nets: NetSets
    app: Mapping[Hostname, AppRule]
    deny_hosts: Mapping[Hostname, RuleId]
    host_rules: Mapping[Hostname, tuple[RuleId, TargetClass]]

    def _lookup(self, ip: IPv4Address) -> tuple[Verdict, TargetClass, RuleId]:
        """The never-list beats everything, then deny beats allow; among allows the most specific network names the rule."""
        if containing(ip, self.nets.never) is not None:
            return Verdict.BLOCK, TargetClass.THIRD_PARTY, NEVER_LIST
        for net, rule in self.nets.deny:
            if ip in net:
                return Verdict.BLOCK, TargetClass.TARGET, rule
        best = None
        for net, rule, target in self.nets.allow:
            if ip in net and (best is None or net.prefixlen > best[0].prefixlen):
                best = (net, rule, target)
        if best is not None:
            return Verdict.ALLOW, best[2], best[1]
        return Verdict.BLOCK, TargetClass.THIRD_PARTY, DEFAULT_DROP

    def network_verdict(self, ip: IPv4Address, port: int, proto: str = "tcp") -> Decision:
        verdict, target, rule = self._lookup(ip)
        return Decision(dest_flow(ip, port, proto), target, Layer.NETWORK, verdict, rule)

    def dns_verdict(self, qname: Hostname) -> Decision:
        if qname in self.deny_hosts:
            return Decision(qname, TargetClass.TARGET, Layer.NETWORK, Verdict.BLOCK, self.deny_hosts[qname])
        if qname in self.pins and qname in self.host_rules:
            rule, target = self.host_rules[qname]
            return Decision(qname, target, Layer.NETWORK, Verdict.ALLOW, rule)
        return Decision(qname, TargetClass.THIRD_PARTY, Layer.NETWORK, Verdict.BLOCK, DNS_UNPINNED)

    def flow_verdict(
        self, ip: IPv4Address, port: int, kind: ClientKind, sni: Hostname | None
    ) -> FlowVerdict:
        dest = dest_flow(ip, port)
        if containing(ip, self.nets.never) is not None:
            return Refuse(self.network_verdict(ip, port))
        if (ip, port) not in self.nets.governed:
            d = self.network_verdict(ip, port)
            return Splice(d) if d.verdict is Verdict.ALLOW else Refuse(d)
        if kind is ClientKind.GARBAGE:
            return Refuse(self._flow_block(dest, ip, UNPARSEABLE))
        if kind is ClientKind.HTTP:
            return Mitm(None, port, tls=False)
        if sni is None:
            return Refuse(self._flow_block(dest, ip, NO_SNI))
        if sni in self.deny_hosts:
            return Refuse(Decision(dest, TargetClass.TARGET, Layer.NETWORK, Verdict.BLOCK, self.deny_hosts[sni]))
        if sni in self.app:
            if ip not in self.pins.get(sni, ()) or port not in self.app[sni].ports:
                return Refuse(self._flow_block(dest, ip, pin_mismatch(sni)))
            return Mitm(sni, port, tls=True)
        return Refuse(self._flow_block(dest, ip, HOST_NOT_GOVERNED))

    def request_verdict(
        self,
        host: Hostname,
        port: int,
        method: str,
        target: str,
        *,
        dst_ip: IPv4Address,
        override_methods: Sequence[str] = (),
    ) -> Decision:
        def decide(verdict: Verdict, rule: RuleId, shown: str, cls: TargetClass = TargetClass.TARGET) -> Decision:
            return Decision(f"{host}:{port} {method} {shown}", cls, Layer.APP, verdict, rule)

        if host in self.deny_hosts:
            return decide(Verdict.BLOCK, self.deny_hosts[host], "-")
        rule = self.app.get(host)
        if rule is None or port not in rule.ports:
            return decide(Verdict.BLOCK, HOST_NOT_GOVERNED, "-", TargetClass.THIRD_PARTY)
        if dst_ip not in self.pins.get(host, ()):
            return decide(Verdict.BLOCK, pin_mismatch(host), "-")
        base = RuleId(f"/scope/app/{rule.index}")
        denied = {m.upper() for m in rule.method_deny}
        for candidate in (method, *override_methods):
            upper = candidate.upper()
            if upper in denied:
                j = next(i for i, m in enumerate(rule.method_deny) if m.upper() == upper)
                return decide(Verdict.BLOCK, base.child("method_deny", j), _shown_path(target))
        try:
            path = normalize_path(target)
        except Ambiguous:
            return decide(Verdict.BLOCK, PATH_AMBIGUOUS, "<ambiguous>")
        for j, pattern in enumerate(rule.path_deny):
            if path_matches(pattern, path):
                return decide(Verdict.BLOCK, base.child("path_deny", j), path)
        return decide(Verdict.ALLOW, base, path)

    def _flow_block(self, dest: str, ip: IPv4Address, rule: RuleId) -> Decision:
        verdict, target, _ = self._lookup(ip)
        cls = target if verdict is Verdict.ALLOW else TargetClass.THIRD_PARTY
        return Decision(dest, cls, Layer.NETWORK, Verdict.BLOCK, rule)

    def to_json(self) -> str:
        return json.dumps(
            {
                "version": WIRE_VERSION,
                "manifest_digest": self.manifest_digest,
                "time_box": [t.isoformat() for t in self.time_box],
                "pins": {h: sorted(map(str, ips)) for h, ips in sorted(self.pins.items())},
                "allow": [[str(n), r.pointer, t.value] for n, r, t in self.nets.allow],
                "deny": [[str(n), r.pointer] for n, r in self.nets.deny],
                "governed": sorted([str(ip), port] for ip, port in self.nets.governed),
                "never": [str(n) for n in self.nets.never],
                "app": [
                    {"index": a.index, "host": a.host, "ports": sorted(a.ports),
                     "path_deny": list(a.path_deny), "method_deny": list(a.method_deny)}
                    for a in sorted(self.app.values(), key=lambda a: a.index)
                ],
                "deny_hosts": {h: r.pointer for h, r in sorted(self.deny_hosts.items())},
                "host_rules": {h: [r.pointer, t.value] for h, (r, t) in sorted(self.host_rules.items())},
            },
            sort_keys=True,
            indent=2,
        ) + "\n"

    @classmethod
    def from_json(cls, text: str) -> "ScopePlan":
        raw = json.loads(text)
        if raw.get("version") != WIRE_VERSION:
            raise PlanError(f"unsupported scope-plan version: {raw.get('version')!r}")
        apps = tuple(
            AppRule(a["index"], Hostname(a["host"]), frozenset(a["ports"]),
                    tuple(a["path_deny"]), tuple(a["method_deny"]))
            for a in raw["app"]
        )
        return cls(
            manifest_digest=parse_digest(raw["manifest_digest"]),
            time_box=(datetime.fromisoformat(raw["time_box"][0]), datetime.fromisoformat(raw["time_box"][1])),
            pins={Hostname(h): frozenset(IPv4Address(i) for i in ips) for h, ips in raw["pins"].items()},
            nets=NetSets(
                allow=tuple((IPv4Network(n), RuleId(r), TargetClass(t)) for n, r, t in raw["allow"]),
                deny=tuple((IPv4Network(n), RuleId(r)) for n, r in raw["deny"]),
                governed=frozenset((IPv4Address(ip), port) for ip, port in raw["governed"]),
                never=tuple(IPv4Network(n) for n in raw["never"]),
            ),
            app={a.host: a for a in apps},
            deny_hosts={Hostname(h): RuleId(r) for h, r in raw["deny_hosts"].items()},
            host_rules={Hostname(h): (RuleId(r), TargetClass(t)) for h, (r, t) in raw["host_rules"].items()},
        )


def _shown_path(target: str) -> str:
    """Path shown in the audit for a method block. Falls back to a marker when the target is ambiguous."""
    try:
        return normalize_path(target)
    except Ambiguous:
        return "<ambiguous>"
