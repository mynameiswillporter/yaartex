"""Unit 1 of the T2 broker: the pinned plan, the pure containment contract, and the route table + decide()."""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from compose.spec import Layout  # noqa: E402
from compose.topology import topology_for  # noqa: E402
from scope.model import parse_digest  # noqa: E402

from broker import contract, policy  # noqa: E402
from broker.contract import (  # noqa: E402
    Facts, Refuse, check_exec_body, check_facts, check_network_body, facts_from_create_body, facts_from_inspect,
)
from broker.plan import NAME_PREFIXES, BrokerPlan, BrokerPlanError, load_plan  # noqa: E402
from broker.policy import (  # noqa: E402
    Call, Hijack, Pass, Redirect, ROUTES, decide, match,
)

from tests.support import make_profile, example_plan  # noqa: E402

GOLDEN = Path(__file__).with_name("golden") / "broker"
WORKER_IMG = "sha256:e26a9e3002cdfdd818193d499bf69b587cd6582ded328d5946537ec88c38db10"
EGRESS_IMG = "sha256:359f485c41d54ab8b4275653d91950c9b52645c644b0d4382c1c3165d160871b"
DIGEST = "sha256:" + "ab" * 32


def plan_for(**over) -> BrokerPlan:
    base = dict(
        manifest_digest=parse_digest(DIGEST),
        engagement_id="demo",
        images=frozenset({WORKER_IMG, EGRESS_IMG}),
        net_exact=frozenset({"artex-demo-egress"}),
        net_prefix="artex-demo-task-",
        bind_roots=("/srv/eng/data/tasks", "/srv/eng/data/egress-audit"),
        name_prefixes=NAME_PREFIXES,
        kvm=False,
    )
    base.update(over)
    return BrokerPlan(**base)


def golden(name: str) -> bytes:
    return (GOLDEN / name).read_bytes()


def worker_body(**host_over) -> bytes:
    body = json.loads(golden("worker_create.json"))
    for key, value in host_over.items():
        if value is _DROP:
            body["HostConfig"].pop(key, None)
        else:
            body["HostConfig"][key] = value
    return json.dumps(body).encode()


_DROP = object()


class ContractGolden(unittest.TestCase):
    def test_honest_worker_and_egress_bodies_pass(self):
        plan = plan_for()
        for name in ("worker_create.json", "egress_create.json"):
            facts = facts_from_create_body(golden(name))
            self.assertIsInstance(facts, Facts, name)
            self.assertIsNone(check_facts(facts, plan), name)

    def test_honest_network_and_exec_bodies_pass(self):
        self.assertIsNone(check_network_body(golden("network_create.json"), plan_for()))
        self.assertIsNone(check_exec_body(golden("exec_create.json")))


class ContractViolations(unittest.TestCase):
    def _rule(self, body: bytes) -> str:
        result = facts_from_create_body(body)
        if isinstance(result, Refuse):
            return result.rule
        refuse = check_facts(result, plan_for())
        self.assertIsNotNone(refuse, "expected a refusal")
        return refuse.rule

    def test_each_create_violation_names_its_rule(self):
        cases = {
            "create.privileged": worker_body(Privileged=True),
            "create.cap_add": worker_body(CapAdd=["SYS_ADMIN"]),
            "create.cap_drop": worker_body(CapDrop=[]),
            "create.readonly_rootfs": worker_body(ReadonlyRootfs=False),
            "create.security_opt": worker_body(SecurityOpt=[]),
            "create.network_mode": worker_body(NetworkMode="host"),
            "create.sysctls": worker_body(Sysctls={"net.ipv4.ip_forward": "1"}),
            "create.mounts": worker_body(Mounts=[{"Type": "bind", "Source": "/", "Target": "/host"}]),
            "create.binds": worker_body(Binds=["/etc:/etc:ro"]),
        }
        for rule, body in cases.items():
            with self.subTest(rule=rule):
                self.assertEqual(self._rule(body), rule)

    def test_user_and_image_violations(self):
        body = json.loads(golden("worker_create.json"))
        body["User"] = "0:0"
        self.assertEqual(self._rule(json.dumps(body).encode()), "create.user")
        body = json.loads(golden("worker_create.json"))
        body["Image"] = "sha256:" + "de" * 32
        self.assertEqual(self._rule(json.dumps(body).encode()), "create.image")

    def test_network_mode_none_container_and_unmanaged_are_refused(self):
        for mode in ("none", "container:abc", "bridge", "artex-demo-task-"):
            with self.subTest(mode=mode):
                self.assertEqual(self._rule(worker_body(NetworkMode=mode)), "create.network_mode")

    def test_shared_net_as_create_network_mode_is_refused_but_per_task_net_passes(self):
        # F1b: the shared egress net (plan.net_exact) is join-only, never a create-time NetworkMode. Honest ARTEX creates
        # worker and proxy on a per-task net (net_prefix + task id) and joins the shared net afterward via connect.
        plan = plan_for()
        for shared in plan.net_exact:
            with self.subTest(shared=shared):
                refuse = check_facts(facts_from_create_body(worker_body(NetworkMode=shared)), plan)
                self.assertIsNotNone(refuse)
                self.assertEqual(refuse.rule, "create.network_shared")
        self.assertIsNone(check_facts(facts_from_create_body(worker_body(NetworkMode="artex-demo-task-t1")), plan))

    def test_device_and_group_passthrough_refused_when_kvm_off(self):
        body = worker_body(Devices=[{"PathOnHost": "/dev/kvm", "PathInContainer": "/dev/kvm", "CgroupPermissions": "rw"}])
        facts = facts_from_create_body(body)
        self.assertEqual(check_facts(facts, plan_for()).rule, "create.devices")
        self.assertIsNone(check_facts(facts, plan_for(kvm=True)))
        bad = worker_body(Devices=[{"PathOnHost": "/dev/sda"}])
        self.assertEqual(check_facts(facts_from_create_body(bad), plan_for(kvm=True)).rule, "create.devices")

    def test_unknown_key_top_and_hostconfig(self):
        body = json.loads(golden("worker_create.json"))
        body["Shell"] = ["/bin/sh"]
        self.assertEqual(self._rule(json.dumps(body).encode()), "create.unknown_field")
        self.assertEqual(self._rule(worker_body(CgroupParent="/x")), "create.unknown_field")

    def test_wrong_case_key_is_unknown(self):
        for raw in (
            b'{"Image":"x","HostConfig":{"privileged":true}}',
            b'{"Image":"x","HostConfig":{"capadd":["SYS_ADMIN"]}}',
            b'{"image":"x"}',
        ):
            with self.subTest(raw=raw):
                self.assertEqual(self._rule(raw), "create.unknown_field")

    def test_duplicate_key_is_refused(self):
        raw = b'{"Image":"x","Image":"y","HostConfig":{}}'
        self.assertEqual(self._rule(raw), "create.duplicate_key")
        raw = b'{"HostConfig":{"CapDrop":["ALL"],"CapDrop":[]}}'
        self.assertEqual(self._rule(raw), "create.duplicate_key")

    def test_case_variant_duplicate_key_is_refused_at_every_depth(self):
        # Go's decoder folds case and keeps the last value, so a case-variant is a duplicate the contract must catch.
        raw = b'{"Image":"x","image":"y","HostConfig":{}}'
        self.assertEqual(self._rule(raw), "create.duplicate_key")
        raw = b'{"HostConfig":{"capdrop":["ALL"],"CapDrop":[]}}'
        self.assertEqual(self._rule(raw), "create.duplicate_key")

    def test_device_casefold_dup_cannot_smuggle_a_device_even_with_kvm(self):
        # The O2 payload: the broker reads exact-case PathOnHost (/dev/kvm) while the daemon would honour the attacker's
        # last-wins pathonhost (/dev/sda). The case-variant inside the nested device object is refused at parse time, so
        # it never reaches check_facts, kvm on or off.
        body = worker_body(Devices=[{
            "PathOnHost": "/dev/kvm", "pathonhost": "/dev/sda",
            "PathInContainer": "/dev/kvm", "CgroupPermissions": "rw"}])
        self.assertEqual(facts_from_create_body(body).rule, "create.duplicate_key")

    def test_unknown_device_subkey_is_refused(self):
        # A device entry carrying a field _device_paths never inspects must not slip through to the folding daemon.
        for dev in ({"PathOnHost": "/dev/kvm", "CgroupPermissions": "rwm", "Weight": 500},
                    {"PathOnHost": "/dev/kvm", "pathincontainer": "/dev/sda"}):
            with self.subTest(dev=dev):
                result = facts_from_create_body(worker_body(Devices=[dev]))
                self.assertIsInstance(result, Refuse)
                self.assertIn(result.rule, ("create.unknown_field", "create.duplicate_key"))

    def test_malformed_body_is_refused(self):
        self.assertEqual(self._rule(b"not json"), "create.body")
        self.assertEqual(self._rule(b"[1,2,3]"), "create.body")


class NetworkAndExecViolations(unittest.TestCase):
    def test_network_violations(self):
        good = json.loads(golden("network_create.json"))
        for rule, edit in (
            ("network.name", {"Name": "bridge"}),
            ("network.driver", {"Driver": "macvlan"}),
            ("network.labels", {"Labels": {}}),
            ("network.unknown_field", {"IPAM": {}}),
        ):
            with self.subTest(rule=rule):
                body = {**good, **edit}
                self.assertEqual(check_network_body(json.dumps(body).encode(), plan_for()).rule, rule)

    def test_exec_violations(self):
        good = json.loads(golden("exec_create.json"))
        for rule, edit in (
            ("exec.attach_stdin", {"AttachStdin": True}),
            ("exec.tty", {"Tty": True}),
            ("exec.user", {"User": "0:0"}),
            ("exec.privileged", {"Privileged": True}),
            ("exec.unknown_field", {"Detach": True}),
        ):
            with self.subTest(rule=rule):
                body = {**good, **edit}
                self.assertEqual(check_exec_body(json.dumps(body).encode()).rule, rule)


class InspectContract(unittest.TestCase):
    def _inspect(self, **host_over) -> dict:
        host = {
            "ReadonlyRootfs": True, "CapDrop": ["ALL"], "SecurityOpt": ["no-new-privileges:true"],
            "NetworkMode": "artex-demo-task-t1", "Binds": ["/srv/eng/data/tasks/t1:/workspace:rw"],
        }
        host.update(host_over)
        return {"Config": {"Image": WORKER_IMG, "User": "10001:10001", "Labels": {}}, "HostConfig": host}

    def test_honest_inspect_passes_and_privileged_inspect_refuses(self):
        facts = facts_from_inspect(self._inspect())
        self.assertIsInstance(facts, Facts)
        self.assertIsNone(check_facts(facts, plan_for()))
        facts = facts_from_inspect(self._inspect(Privileged=True))
        self.assertEqual(check_facts(facts, plan_for()).rule, "create.privileged")

    def test_create_and_inspect_share_one_contract(self):
        from_body = facts_from_create_body(golden("worker_create.json"))
        from_daemon = facts_from_inspect(self._inspect())
        self.assertEqual(check_facts(from_body, plan_for()), check_facts(from_daemon, plan_for()))

    def test_captured_rootless_inspect_passes_and_a_mutation_refuses(self):
        """A real GET /containers/{id}/json from rootless Docker 29. Config.Image comes back as the exact sha256 id the
        create body sent (no tag/digest normalization), and NetworkMode/Binds verbatim, so the start-time check passes an
        honest container. A single mutated field refuses."""
        captured = json.loads(golden("worker_inspect.json"))
        self.assertEqual(captured["Config"]["Image"], WORKER_IMG)
        honest = facts_from_inspect(captured)
        self.assertIsInstance(honest, Facts)
        self.assertIsNone(check_facts(honest, plan_for()))
        captured["HostConfig"]["CapAdd"] = ["SYS_ADMIN"]
        self.assertEqual(check_facts(facts_from_inspect(captured), plan_for()).rule, "create.cap_add")


class RouteTable(unittest.TestCase):
    def test_fifteen_routes_each_with_a_policy_and_a_unique_identity(self):
        self.assertEqual(len(ROUTES), 15)
        self.assertEqual(len({r.name for r in ROUTES}), 15)
        self.assertEqual(len({(r.method, r.template) for r in ROUTES}), 15)
        for r in ROUTES:
            self.assertTrue(callable(r.policy), r.name)

    def test_match_finds_every_route_and_captures_params(self):
        samples = {
            ("GET", "/_ping"): "ping",
            ("GET", "/info"): "info",
            ("GET", "/containers/json"): "container.list",
            ("POST", "/containers/create"): "container.create",
            ("POST", "/containers/abc/start"): "container.start",
            ("GET", "/containers/abc/json"): "container.inspect",
            ("DELETE", "/containers/abc"): "container.delete",
            ("POST", "/containers/abc/exec"): "exec.create",
            ("POST", "/exec/abc/start"): "exec.start",
            ("GET", "/exec/abc/json"): "exec.inspect",
            ("GET", "/networks"): "network.list",
            ("GET", "/networks/n1"): "network.inspect",
            ("POST", "/networks/create"): "network.create",
            ("POST", "/networks/n1/connect"): "network.connect",
            ("DELETE", "/networks/n1"): "network.delete",
        }
        covered = set()
        for (method, path), name in samples.items():
            hit = match(method, path)
            self.assertIsNotNone(hit, (method, path))
            self.assertEqual(hit[0].name, name)
            covered.add(name)
        self.assertEqual(covered, {r.name for r in ROUTES})

    def test_unlisted_and_versioned_requests_do_not_match(self):
        for method, path in (("POST", "/containers/abc/pause"), ("GET", "/version"),
                             ("GET", "/v1.45/containers/json"), ("PUT", "/containers/abc")):
            self.assertIsNone(match(method, path), (method, path))


class StubResolver:
    def __init__(self, *, container=None, facts=None, exec_target=None, proxy=None, network=None):
        self._container = container
        self._facts = facts
        self._exec = exec_target
        self._proxy = proxy
        self._network = network

    async def owned_container(self, ref):
        return self._container if self._container is not None else Refuse(contract.RuleId("delete.foreign"), 403)

    async def owned_proxy(self, ref):
        return self._proxy if self._proxy is not None else Refuse(contract.RuleId("owner.component"), 403)

    async def owned_network(self, ref):
        return self._network if self._network is not None else Refuse(contract.RuleId("owner.foreign"), 403)

    async def inspect_facts(self, cid):
        return self._facts

    async def exec_container(self, exec_id):
        return self._exec if self._exec is not None else Refuse(contract.RuleId("exec.foreign"), 403)


HONEST_FACTS = Facts(
    image=WORKER_IMG, user="10001:10001", cap_drop=frozenset({"ALL"}), cap_add=frozenset(), privileged=False,
    readonly_rootfs=True, security_opt=frozenset({"no-new-privileges:true"}), network_mode="artex-demo-task-t1",
    binds=(("/srv/eng/data/tasks/t1", "/workspace", "rw"),), devices=(), group_add=(), has_structured_mounts=False,
    has_sysctls=False,
)
CID = policy.ContainerId("a" * 64)


def call_for(method: str, path: str, *, body: bytes = b"", query: dict | None = None) -> Call:
    hit = match(method, path)
    assert hit is not None, (method, path)
    route, params = hit
    return Call(route=route, method=method, path=path, query_string="", params=params, query=query or {}, body=body)


class Decide(unittest.IsolatedAsyncioTestCase):
    def deps(self, resolver=None):
        return policy.Deps(plan=plan_for(), resolver=resolver or StubResolver())

    async def verdict(self, call, resolver=None):
        return (await decide(call, self.deps(resolver))).verdict

    async def test_pass_through_allows(self):
        self.assertIsInstance(await self.verdict(call_for("GET", "/_ping")), Pass)

    async def test_create_honest_passes_and_bad_name_refused(self):
        ok = call_for("POST", "/containers/create", body=golden("worker_create.json"),
                      query={"name": ["artex-worker-t1"]})
        self.assertIsInstance(await self.verdict(ok), Pass)
        bad = call_for("POST", "/containers/create", body=golden("worker_create.json"), query={"name": ["evil"]})
        v = await self.verdict(bad)
        self.assertIsInstance(v, Refuse)
        self.assertEqual(v.rule, "create.name")

    async def test_list_reads_pass_with_or_without_a_filter(self):
        for call in (
            call_for("GET", "/containers/json"),
            call_for("GET", "/networks"),
            call_for("GET", "/networks", query={"filters": [json.dumps({"label": ["artex.managed_by=artex-runner"]})]}),
        ):
            self.assertIsInstance(await self.verdict(call), Pass)

    async def test_start_redirects_a_name_to_the_resolved_id(self):
        call = call_for("POST", "/containers/artex-worker-t1/start")
        v = await self.verdict(call, StubResolver(container=CID, facts=HONEST_FACTS))
        self.assertIsInstance(v, Redirect)
        self.assertEqual(v.target, f"/containers/{CID}/start")

    async def test_start_passes_when_ref_is_already_the_id(self):
        call = call_for("POST", f"/containers/{CID}/start")
        v = await self.verdict(call, StubResolver(container=CID, facts=HONEST_FACTS))
        self.assertIsInstance(v, Pass)

    async def test_start_refuses_a_container_failing_the_contract_at_start(self):
        bad = Facts(**{**HONEST_FACTS.__dict__, "privileged": True})
        call = call_for("POST", "/containers/artex-worker-t1/start")
        v = await self.verdict(call, StubResolver(container=CID, facts=bad))
        self.assertIsInstance(v, Refuse)
        self.assertEqual(v.rule, "create.privileged")

    async def test_delete_foreign_name_is_refused(self):
        call = call_for("DELETE", "/containers/gate", query={})
        v = await self.verdict(call, StubResolver(container=None))
        self.assertIsInstance(v, Refuse)
        self.assertEqual(v.rule, "delete.foreign")

    async def test_exec_start_hijacks_an_owned_exec(self):
        call = call_for("POST", "/exec/abc/start")
        self.assertIsInstance(await self.verdict(call, StubResolver(exec_target=CID)), Hijack)

    async def test_exec_create_screens_the_body(self):
        ok = call_for("POST", "/containers/artex-worker-t1/exec", body=golden("exec_create.json"))
        self.assertIsInstance(await self.verdict(ok, StubResolver(container=CID)), Redirect)
        bad = call_for("POST", "/containers/artex-worker-t1/exec",
                       body=b'{"AttachStdin":true,"User":"10001:10001"}')
        v = await self.verdict(bad, StubResolver(container=CID))
        self.assertIsInstance(v, Refuse)
        self.assertEqual(v.rule, "exec.attach_stdin")

    async def test_network_create_and_delete(self):
        ok = call_for("POST", "/networks/create", body=golden("network_create.json"))
        self.assertIsInstance(await self.verdict(ok), Pass)
        # Delete is ownership-gated now: the shared egress net (no managed-by label) resolves to owner.foreign, so a
        # runner cannot drop it by name and DoS every task.
        bad = call_for("DELETE", "/networks/artex-demo-egress")
        v = await self.verdict(bad)
        self.assertIsInstance(v, Refuse)
        self.assertEqual(v.rule, "owner.foreign")
        # An owned per-task net redirects to the resolved immutable id (delete-by-name TOCTOU closed).
        nid = policy.NetworkId("b" * 64)
        good = call_for("DELETE", "/networks/artex-demo-task-t1")
        v = await self.verdict(good, StubResolver(network=nid))
        self.assertIsInstance(v, Redirect)
        self.assertEqual(v.target, f"/networks/{nid}")

    async def test_connect_requires_an_owned_proxy_and_a_plan_network(self):
        body = json.dumps({"Container": "a" * 64}).encode()
        # Network outside the plan is refused before the container is even resolved.
        off_plan = call_for("POST", "/networks/bridge/connect", body=body)
        v = await self.verdict(off_plan, StubResolver(proxy=CID))
        self.assertIsInstance(v, Refuse)
        self.assertEqual(v.rule, "network.connect")
        # Plan network, owned proxy in the body: allowed.
        ok = call_for("POST", "/networks/artex-demo-egress/connect", body=body)
        self.assertIsInstance(await self.verdict(ok, StubResolver(proxy=CID)), Pass)
        # Plan network, but the body names a non-proxy owned container (a worker): refused.
        v = await self.verdict(ok, StubResolver(proxy=None))
        self.assertIsInstance(v, Refuse)
        self.assertEqual(v.rule, "owner.component")
        # A body that is not exactly {"Container": <64-hex id>} is refused (no EndpointConfig alias, no bare name).
        for raw in (b'{"Container":"artex-worker-t1"}', b'{"Container":"a","EndpointConfig":{"Aliases":["x"]}}'):
            v = await self.verdict(call_for("POST", "/networks/artex-demo-egress/connect", body=raw),
                                   StubResolver(proxy=CID))
            self.assertIsInstance(v, Refuse)

    async def test_exec_inspect_is_ownership_gated(self):
        ok = call_for("GET", "/exec/abc/json")
        self.assertIsInstance(await self.verdict(ok, StubResolver(exec_target=CID)), Pass)
        v = await self.verdict(ok, StubResolver(exec_target=None))
        self.assertIsInstance(v, Refuse)
        self.assertEqual(v.rule, "exec.foreign")

    async def test_decide_builds_a_recordable_event(self):
        call = call_for("POST", "/containers/create", body=golden("worker_create.json"),
                        query={"name": ["artex-worker-t1"]})
        ruling = await decide(call, self.deps())
        self.assertEqual(set(ruling.event.fields()), {"method", "path", "target", "verdict", "rule", "resolved_id"})
        self.assertEqual(ruling.event.verdict, "allow")


class PlanDerivation(unittest.TestCase):
    def test_derive_matches_topology_profile_and_layout(self):
        bp = BrokerPlan.derive(example_plan(), "demo", make_profile(), Layout(Path("/srv/eng")))
        topo = topology_for("demo")
        self.assertEqual(bp.net_exact, frozenset({topo.egress_name}))
        self.assertEqual(bp.net_prefix, topo.task_net_prefix)
        self.assertEqual(bp.bind_roots, ("/srv/eng/data/tasks", "/srv/eng/data/egress-audit"))
        self.assertEqual(bp.images, frozenset({"sha256:" + "22" * 32, "sha256:" + "33" * 32}))
        self.assertEqual(bp.name_prefixes, NAME_PREFIXES)
        self.assertEqual(bp.manifest_digest, example_plan().manifest_digest)
        self.assertFalse(bp.kvm)

    def test_round_trip_and_digest_pinning(self):
        import tempfile
        bp = plan_for()
        self.assertEqual(BrokerPlan.from_json(bp.to_json()), bp)
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            fh.write(bp.to_json())
            path = Path(fh.name)
        self.assertEqual(load_plan(path, DIGEST), bp)
        with self.assertRaises(BrokerPlanError):
            load_plan(path, "sha256:" + "99" * 32)


if __name__ == "__main__":
    unittest.main()
