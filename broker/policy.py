"""The route table, the verdict union, and the per-route policies. ROUTES is the single source of truth: the closed
set of endpoints the broker serves. A method+path that matches no route is Refuse(route.unknown) in the caller, so the
allow-list is the table itself, not a maintained deny-list.

The Verdict union encodes the load-bearing invariant structurally: no constructor carries a replacement request body. A
body is forwarded verbatim (Pass, Hijack) or the request is refused. Redirect rewrites only the request-target, to swap
a client-supplied name for the daemon's immutable id, which is how the name-targeted DELETE loses its TOCTOU window. The
executor that runs these verdicts is service.py (Unit 2); this module only decides.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Awaitable, Callable, Mapping, NewType, Protocol, runtime_checkable

from broker.contract import (
    Facts, Refuse, RuleId, check_connect_body, check_exec_body, check_facts, check_network_body, facts_from_create_body,
)
from broker.plan import BrokerPlan

ContainerId = NewType("ContainerId", str)
ExecId = NewType("ExecId", str)
NetworkId = NewType("NetworkId", str)

_HEX64 = re.compile(r"[0-9a-f]{64}")
UNKNOWN_ROUTE = RuleId("route.unknown")


@dataclass(frozen=True)
class Pass:
    """Forward the request head and body byte-identical, relay the response unchanged."""


@dataclass(frozen=True)
class Redirect:
    """Forward the request to this request-target instead of the one received, with a client name replaced by the
    daemon's immutable id. Body forwarded verbatim; the only mutation is the path."""
    target: str


@dataclass(frozen=True)
class Hijack:
    """Forward head and body verbatim, then splice both directions until EOF (the exec read-only stream)."""


Verdict = Refuse | Pass | Redirect | Hijack


class Effect(StrEnum):
    READ = "read"      # a refusal is audited; an allow is not, so an audit outage surfaces on the first mutation
    MUTATE = "mutate"  # recorded before it is forwarded


@dataclass(frozen=True)
class BrokerEvent:
    """One broker.decision event's fields. Distinct from the Verdict: the record is what the executor may act on only
    after it is logged."""
    method: str
    path: str
    target: str
    verdict: str          # "allow" | "block"
    rule: str
    resolved_id: str = ""

    def fields(self) -> dict[str, str]:
        return {
            "method": self.method, "path": self.path, "target": self.target,
            "verdict": self.verdict, "rule": self.rule, "resolved_id": self.resolved_id,
        }


@dataclass(frozen=True)
class Ruling:
    event: BrokerEvent
    verdict: Verdict


@dataclass(frozen=True)
class Call:
    """What a policy sees: the matched route, the request-target split into path and raw query, the template captures,
    the parsed query, and the buffered body. Policies never touch wire types."""
    route: "Route"
    method: str
    path: str
    query_string: str
    params: Mapping[str, str]
    query: Mapping[str, list[str]]
    body: bytes


@runtime_checkable
class Resolver(Protocol):
    """The only code that turns a client-supplied ref into the daemon's immutable id, by inspecting the real daemon and
    checking the managed-by label. Defined here, implemented in Unit 2 (resolve.py), stubbed in tests."""

    async def owned_container(self, ref: str) -> ContainerId | Refuse: ...
    async def owned_proxy(self, ref: str) -> ContainerId | Refuse: ...
    async def owned_network(self, ref: str) -> NetworkId | Refuse: ...
    async def inspect_facts(self, cid: ContainerId) -> Facts | Refuse: ...
    async def exec_container(self, exec_id: str) -> ContainerId | Refuse: ...


@dataclass(frozen=True)
class Deps:
    plan: BrokerPlan
    resolver: Resolver


Policy = Callable[[Call, Deps], Awaitable[Ruling]]


def _allow(call: Call, verdict: Verdict, *, target: str = "", resolved_id: str = "") -> Ruling:
    return Ruling(BrokerEvent(call.method, call.path, target, "allow", call.route.name, resolved_id), verdict)


def _block(call: Call, refuse: Refuse, *, target: str = "") -> Ruling:
    return Ruling(BrokerEvent(call.method, call.path, target, "block", refuse.rule, ""), refuse)


def _redirect_target(call: Call, param: str, value: str) -> str:
    path = call.route.template
    for key, captured in call.params.items():
        path = path.replace("{" + key + "}", value if key == param else captured)
    return path + (f"?{call.query_string}" if call.query_string else "")


async def pass_through(call: Call, deps: Deps) -> Ruling:
    return _allow(call, Pass())


async def list_read(call: Call, deps: Deps) -> Ruling:
    """GET /containers/json and GET /networks forward unchanged. A list is a read that carries no Config.Env secret (those
    leak only through single-resource inspect, which stays ownership-gated) and names no resource the runner can act on
    (start, exec, delete, connect and inspect are each ownership-gated). The runner must also discover the compose-created
    egress network, which is intentionally not labelled managed-by so the runner reuses rather than owns it, so a managed-by
    filter cannot be required here."""
    return _allow(call, Pass())


async def create_container(call: Call, deps: Deps) -> Ruling:
    names = call.query.get("name", [])
    name = names[0] if names else None
    if name is None or not name.startswith(deps.plan.name_prefixes):
        return _block(call, Refuse(RuleId("create.name"), 403, str(name)), target=str(name))
    facts = facts_from_create_body(call.body)
    if isinstance(facts, Refuse):
        return _block(call, facts, target=name)
    if (bad := check_facts(facts, deps.plan)) is not None:
        return _block(call, bad, target=name)
    return _allow(call, Pass(), target=name)


async def start_container(call: Call, deps: Deps) -> Ruling:
    ref = call.params["id"]
    cid = await deps.resolver.owned_container(ref)
    if isinstance(cid, Refuse):
        return _block(call, cid, target=ref)
    facts = await deps.resolver.inspect_facts(cid)
    if isinstance(facts, Refuse):
        return _block(call, facts, target=ref)
    if (bad := check_facts(facts, deps.plan)) is not None:
        return _block(call, bad, target=ref)
    return _owned_verdict(call, ref, cid)


async def owned_container(call: Call, deps: Deps) -> Ruling:
    ref = call.params["id"]
    cid = await deps.resolver.owned_container(ref)
    if isinstance(cid, Refuse):
        return _block(call, cid, target=ref)
    return _owned_verdict(call, ref, cid)


async def exec_create(call: Call, deps: Deps) -> Ruling:
    ref = call.params["id"]
    cid = await deps.resolver.owned_container(ref)
    if isinstance(cid, Refuse):
        return _block(call, cid, target=ref)
    if (bad := check_exec_body(call.body)) is not None:
        return _block(call, bad, target=ref)
    return _owned_verdict(call, ref, cid)


async def exec_start(call: Call, deps: Deps) -> Ruling:
    exec_id = call.params["id"]
    cid = await deps.resolver.exec_container(exec_id)
    if isinstance(cid, Refuse):
        return _block(call, cid, target=exec_id)
    return _allow(call, Hijack(), target=exec_id, resolved_id=cid)


async def owned_exec(call: Call, deps: Deps) -> Ruling:
    """GET /exec/{id}/json. Inspect leaks the exec's command and exit, so it is ownership-gated like the container reads:
    resolve the exec to its container and require that container be runner-managed. Honest ARTEX only inspects execs it
    created in its own worker."""
    exec_id = call.params["id"]
    cid = await deps.resolver.exec_container(exec_id)
    if isinstance(cid, Refuse):
        return _block(call, cid, target=exec_id)
    return _allow(call, Pass(), target=exec_id, resolved_id=cid)


async def create_network(call: Call, deps: Deps) -> Ruling:
    if (bad := check_network_body(call.body, deps.plan)) is not None:
        return _block(call, bad)
    return _allow(call, Pass())


async def connect_network(call: Call, deps: Deps) -> Ruling:
    """Attach a container to a network. The network stays plan-membership-gated (honest ARTEX attaches its egress-proxy
    to the shared, unowned egress net). The CONTAINER is authorized by its runner-set managed-by+component labels
    (resolve.owned_proxy): the broker admits only a container the runner labelled artex.component=egress-proxy.

    This is a bar-raising check, NOT a hard guarantee of egress-net membership. The runner sets component and managed-by
    in the create body (sandbox/docker.go), so a fully compromised runner can label a worker-in-disguise as the proxy and
    pass this gate. The broker cannot tell a benign proxy from a worker from the create body alone, so it does not claim
    to. Egress-net membership is ultimately enforced by T1, not here. The egress net's router is the gate, whose nft
    redirect scopes every egress TCP off that net through the scope proxy, so even a container the runner wrongly placed
    on the egress net has its egress scoped and blocked by T1 (proven by smoke/broker-policy.sh probe (o)). The body is
    screened to exactly {"Container": <immutable id>}, which blocks an EndpointConfig alias on the shared net."""
    name = call.params["name"]
    if not deps.plan.network_allowed(name):
        return _block(call, Refuse(RuleId("network.connect"), 403, name), target=name)
    container = check_connect_body(call.body)
    if isinstance(container, Refuse):
        return _block(call, container, target=name)
    cid = await deps.resolver.owned_proxy(container)
    if isinstance(cid, Refuse):
        return _block(call, cid, target=container)
    return _allow(call, Pass(), target=name, resolved_id=cid)


async def inspect_network(call: Call, deps: Deps) -> Ruling:
    """GET /networks/{name}. A read, kept plan-membership-gated like list_read: honest ARTEX inspects the shared egress
    net (sandbox/docker.go ensureNetwork) as well as its own task nets, so ownership cannot be required here."""
    name = call.params["name"]
    if not deps.plan.network_allowed(name):
        return _block(call, Refuse(RuleId("network.name"), 403, name), target=name)
    return _allow(call, Pass(), target=name)


async def delete_network(call: Call, deps: Deps) -> Ruling:
    """DELETE /networks/{name}. Ownership-gated, not name-in-plan: the network must carry artex.managed_by=artex-runner,
    so the shared compose-created egress net (labelled artex-v1.*, never managed-by) is not a legal delete target and a
    runner cannot DoS every task by dropping it. Redirect to the resolved id closes the delete-by-name TOCTOU."""
    name = call.params["name"]
    nid = await deps.resolver.owned_network(name)
    if isinstance(nid, Refuse):
        return _block(call, nid, target=name)
    if name == nid:
        return _allow(call, Pass(), target=name, resolved_id=nid)
    return _allow(call, Redirect(_redirect_target(call, "name", nid)), target=name, resolved_id=nid)


def _owned_verdict(call: Call, ref: str, cid: ContainerId) -> Ruling:
    """Act by the id that was verified, never the name: Pass when the client already named the id, else Redirect so the
    daemon receives the immutable id the broker checked."""
    if ref == cid:
        return _allow(call, Pass(), target=ref, resolved_id=cid)
    return _allow(call, Redirect(_redirect_target(call, "id", cid)), target=ref, resolved_id=cid)


@dataclass(frozen=True)
class Route:
    name: str
    method: str
    template: str
    effect: Effect
    stream: bool
    policy: Policy

    def regex(self) -> re.Pattern[str]:
        parts = [re.escape(seg) if not (seg.startswith("{") and seg.endswith("}")) else f"(?P<{seg[1:-1]}>[^/]+)"
                 for seg in self.template.split("/")]
        return re.compile("^" + "/".join(parts) + "$")


R, W = Effect.READ, Effect.MUTATE
ROUTES: tuple[Route, ...] = (
    Route("ping", "GET", "/_ping", R, False, pass_through),
    Route("info", "GET", "/info", R, False, pass_through),
    Route("container.list", "GET", "/containers/json", R, False, list_read),
    Route("container.create", "POST", "/containers/create", W, False, create_container),
    Route("container.start", "POST", "/containers/{id}/start", W, False, start_container),
    Route("container.inspect", "GET", "/containers/{id}/json", R, False, owned_container),
    Route("container.delete", "DELETE", "/containers/{id}", W, False, owned_container),
    Route("exec.create", "POST", "/containers/{id}/exec", W, False, exec_create),
    Route("exec.start", "POST", "/exec/{id}/start", W, True, exec_start),
    Route("exec.inspect", "GET", "/exec/{id}/json", R, False, owned_exec),
    Route("network.list", "GET", "/networks", R, False, list_read),
    Route("network.inspect", "GET", "/networks/{name}", R, False, inspect_network),
    Route("network.create", "POST", "/networks/create", W, False, create_network),
    Route("network.connect", "POST", "/networks/{name}/connect", W, False, connect_network),
    Route("network.delete", "DELETE", "/networks/{name}", W, False, delete_network),
)

_COMPILED: tuple[tuple[Route, re.Pattern[str]], ...] = tuple((r, r.regex()) for r in ROUTES)


def match(method: str, path: str) -> tuple[Route, dict[str, str]] | None:
    """First route whose method and compiled template match the path. No match is the caller's Refuse(route.unknown):
    an unlisted method, path, or versioned prefix never reaches a policy."""
    for route, pattern in _COMPILED:
        if route.method == method and (m := pattern.match(path)) is not None:
            return route, m.groupdict()
    return None


async def decide(call: Call, deps: Deps) -> Ruling:
    """Run the matched route's policy. The caller matches first and refuses an unmatched request as route.unknown."""
    return await call.route.policy(call, deps)
