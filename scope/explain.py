"""`scope explain`: the verdict the proxy would reach for one request, from the same plan and the same functions.

A name the plan does not pin never reaches the proxy: DNS refuses it, so its verdict is the DNS verdict."""
from __future__ import annotations

from urllib.parse import urlsplit

from scope.model import ClientKind, Decision, Refuse, parse_hostname
from scope.plan import PlanError, ScopePlan


def explain(plan: ScopePlan, method: str, url: str) -> Decision:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise PlanError(f"expected an http(s) URL with a host: {url!r}")
    try:
        host = parse_hostname(parts.hostname)
    except ValueError as exc:
        raise PlanError(str(exc)) from exc
    port = parts.port or (443 if parts.scheme == "https" else 80)
    target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    pinned = sorted(plan.pins.get(host, ()))
    if not pinned:
        return plan.dns_verdict(host)
    ip = pinned[0]
    kind = ClientKind.TLS if parts.scheme == "https" else ClientKind.HTTP
    verdict = plan.flow_verdict(ip, port, kind, host if kind is ClientKind.TLS else None)
    if isinstance(verdict, Refuse):
        return verdict.decision
    return plan.request_verdict(host, port, method, target, dst_ip=ip)

