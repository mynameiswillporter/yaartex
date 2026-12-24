import json
import subprocess
import sys
import unittest
from dataclasses import replace
from ipaddress import IPv4Address as IP, IPv4Network as Net
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from compose.effects import DockerError, HostFence  # noqa: E402
from compose.spec import render_nft  # noqa: E402
from compose.topology import RUNNER_PORT, topology_for  # noqa: E402
from proxy import router  # noqa: E402
from scope.compile import compile_plan  # noqa: E402
from tests.support import PINS, concrete_manifest, example_plan  # noqa: E402
from tests.test_compose import fixed_spec  # noqa: E402

TOPO = topology_for("acme-2026-12")


def compose():
    return yaml.safe_load(fixed_spec().compose_yaml)


class TopologyShape(unittest.TestCase):
    def test_addresses_derive_from_the_id_and_sit_in_their_own_subnets(self):
        self.assertEqual(topology_for("acme-2026-12"), TOPO)
        self.assertNotEqual(topology_for("other-2026-12").egress, TOPO.egress)
        self.assertIn(TOPO.router, TOPO.egress)
        self.assertIn(TOPO.egress_gate, TOPO.egress)
        self.assertIn(TOPO.runner, TOPO.runner_net)
        self.assertIn(TOPO.runner_gate, TOPO.runner_net)
        self.assertIn(TOPO.wan_gateway, TOPO.wan)
        self.assertEqual(len({TOPO.router, TOPO.egress_gate}), 2)
        self.assertEqual(len({TOPO.runner, TOPO.runner_gate}), 2)
        nets = TOPO.reserved
        self.assertFalse(any(a.overlaps(b) for i, a in enumerate(nets) for b in nets[i + 1:]))

    def test_the_bridge_name_fits_an_interface_name(self):
        for engagement in ("a", "acme-2026-12", "x" * 40):
            self.assertLessEqual(len(topology_for(engagement).bridge), 15)

    def test_the_egress_network_is_what_the_proof_needs(self):
        spec = TOPO.egress_network()
        self.assertNotIn("internal", spec)
        self.assertEqual(spec["driver"], "bridge")
        self.assertEqual(spec["driver_opts"]["com.docker.network.bridge.inhibit_ipv4"], "true")
        self.assertEqual(spec["driver_opts"]["com.docker.network.bridge.name"], TOPO.bridge)
        self.assertEqual(spec["ipam"]["config"], [{"subnet": str(TOPO.egress), "gateway": str(TOPO.router)}])

    def test_the_runner_network_is_internal_and_the_wan_network_is_not(self):
        self.assertTrue(TOPO.runner_network()["internal"])
        self.assertNotIn("internal", TOPO.wan_network())

    def test_the_host_fence_drops_from_the_egress_bridge_on_forward_and_input_in_both_families(self):
        rules = TOPO.fence_rules
        self.assertEqual(
            [(binary, rule[0]) for binary, rule in rules],
            [("iptables", "DOCKER-USER"), ("iptables", "INPUT"), ("ip6tables", "DOCKER-USER"), ("ip6tables", "INPUT")],
        )
        for _binary, rule in rules:
            self.assertEqual((rule[1], rule[2], rule[-2:]), ("-i", TOPO.bridge, ("-j", "DROP")))
            self.assertIn(f"artex-{TOPO.engagement_id}", rule)
            if rule[0] == "DOCKER-USER":
                self.assertEqual(rule[3:6], ("!", "-o", TOPO.bridge))
            else:
                self.assertNotIn("-o", rule)


class RenderedWiring(unittest.TestCase):
    def setUp(self):
        self.doc = compose()
        self.services = self.doc["services"]

    def test_the_runner_is_pointed_at_the_pre_created_egress_network_and_the_gate_as_its_resolver(self):
        env = self.services["artex-runner"]["environment"]
        self.assertEqual(env["ARTEX_EGRESS_NET"], self.doc["networks"]["egress"]["name"])
        self.assertEqual(env["ARTEX_TASK_DNS"], str(TOPO.router))
        self.assertEqual(self.doc["networks"]["egress"]["ipam"]["config"][0]["gateway"], env["ARTEX_TASK_DNS"])
        self.assertTrue(env["ARTEX_TASK_NET_PREFIX"].startswith(f"artex-{TOPO.engagement_id}-"))
        self.assertEqual(env["ARTEX_CAPTURE_UPSTREAM"], "")

    def test_required_mode_stays_on_and_the_runner_fails_a_worker_that_cannot_enforce_landlock(self):
        self.assertEqual(self.services["artex"]["environment"]["ARTEX_SANDBOX"], "required")
        self.assertEqual(self.services["artex-runner"]["environment"]["ARTEX_LANDLOCK"], "required")

    def test_only_the_broker_holds_the_real_engine_socket_and_the_runner_holds_the_filtered_one(self):
        real = "/host/real-engine.sock"
        services = yaml.safe_load(fixed_spec(docker_sock=Path(real)).compose_yaml)["services"]
        for name, svc in services.items():
            holds_real = any(isinstance(v, dict) and v["source"] == real for v in svc.get("volumes", []))
            self.assertEqual(holds_real, name == "broker", name)
        runner_socks = [v for v in services["artex-runner"]["volumes"]
                        if isinstance(v, dict) and "docker.sock" in v["target"]]
        self.assertEqual(len(runner_socks), 1)
        self.assertNotEqual(runner_socks[0]["source"], real)
        self.assertTrue(runner_socks[0]["source"].endswith("/run/broker-sock/docker.sock"))

    def test_the_runner_keeps_one_capability_and_has_no_way_out_but_the_engine(self):
        runner = self.services["artex-runner"]
        self.assertEqual((runner["cap_drop"], runner["cap_add"]), (["ALL"], ["CHOWN"]))
        self.assertEqual(list(runner["networks"]), ["runner"])
        self.assertTrue(self.doc["networks"]["runner"]["internal"])

    def test_the_panel_reaches_the_runner_by_address_and_the_token_is_in_no_rendered_file(self):
        url = self.services["artex"]["environment"]["ARTEX_RUNNER_URL"]
        self.assertEqual(url, f"http://{TOPO.runner}:{RUNNER_PORT}")
        self.assertEqual(self.services["artex-runner"]["networks"]["runner"]["ipv4_address"], str(TOPO.runner))
        self.assertNotIn("ARTEX_RUNNER_TOKEN", json.dumps(self.doc.get("services", {}).get("artex", {}).get("environment", {})))

    def test_the_gate_leaves_by_the_wan_leg_and_forwards_nothing(self):
        gate = self.services["gate"]
        self.assertEqual(set(gate["networks"]), {"wan", "egress", "runner"})
        self.assertGreater(gate["networks"]["wan"]["gw_priority"], gate["networks"]["egress"].get("gw_priority", 0))
        self.assertEqual(gate["sysctls"]["net.ipv4.ip_forward"], "0")
        self.assertEqual(gate["sysctls"]["net.ipv4.conf.all.arp_ignore"], "1")
        self.assertEqual(gate["networks"]["egress"]["ipv4_address"], str(TOPO.egress_gate))

    def test_the_gate_and_the_runner_start_in_that_order_before_any_task_proxy_can_exist(self):
        self.assertEqual(self.services["artex-runner"]["depends_on"],
                         {"gate": {"condition": "service_healthy"}, "broker": {"condition": "service_healthy"}})
        self.assertIn("artex-runner", self.services["artex"]["depends_on"])

    def test_the_gate_is_told_the_subnet_it_routes_the_address_it_holds_and_where_to_listen(self):
        cmd = self.services["gate"]["command"]
        for flag, want in (("--egress-subnet", TOPO.egress), ("--router", TOPO.router), ("--egress-addr", TOPO.egress_gate)):
            self.assertEqual(cmd[cmd.index(flag) + 1], str(want))
        health = self.services["gate"]["healthcheck"]["test"]
        self.assertEqual(health[health.index("--egress-addr") + 1], str(TOPO.egress_gate))

    def test_artex_keeps_its_capabilities_and_its_data_is_the_only_writable_mount(self):
        artex = self.services["artex"]
        self.assertEqual(artex["cap_drop"], ["ALL"])
        self.assertEqual([v["target"] for v in artex["volumes"] if not v["read_only"]], ["/app/data"])


class RouterRules(unittest.TestCase):
    def setUp(self):
        self.text = render_nft(example_plan(), 8081, TOPO)
        self.lines = [l.strip() for l in self.text.splitlines()]
        self.egress = str(TOPO.egress)

    def test_every_tcp_flow_from_the_egress_subnet_is_redirected_and_dns_goes_to_the_pinned_resolver(self):
        pre = self.lines[self.lines.index("chain nat_pre {"):]
        pre = pre[:pre.index("}")]
        self.assertEqual([l for l in pre if "redirect" in l], [
            f"ip saddr {self.egress} udp dport 53 redirect to :5353",
            f"ip saddr {self.egress} tcp dport 53 redirect to :5353",
            f"ip saddr {self.egress} meta l4proto tcp redirect to :15001",
        ])

    def test_nothing_is_forwarded_and_the_rest_of_what_a_task_proxy_sends_is_logged_then_dropped_before_routing(self):
        forward = self.lines[self.lines.index("chain forward {"):]
        forward = forward[:forward.index("}")]
        self.assertEqual(forward, ["chain forward {", "type filter hook forward priority 0; policy drop;"])
        pre = self.lines[self.lines.index("chain pre_filter {"):]
        pre = pre[:pre.index("}")]
        self.assertIn("hook prerouting priority -50", pre[1])
        self.assertEqual(pre[2:4], [f"ip saddr {self.egress} meta l4proto tcp return", f"ip saddr {self.egress} udp dport {{ 53, 5353 }} return"])
        self.assertIn('prefix "F:block:builtin:default_drop"', pre[4])
        self.assertEqual(pre[5], f"ip saddr {self.egress} drop")
        self.assertFalse(any(l.endswith(" accept") for l in pre[2:]))

    def test_the_egress_subnet_may_reach_only_the_two_listeners_after_redirect(self):
        inp = self.lines[self.lines.index("chain in {"):]
        inp = inp[:inp.index("}")]
        self.assertEqual([l for l in inp if self.egress in l], [
            f"ip saddr {self.egress} tcp dport 15001 accept",
            f"ip saddr {self.egress} udp dport 5353 accept",
            f"ip saddr {self.egress} tcp dport 5353 accept",
        ])

    def test_the_runner_is_reachable_on_one_port_ahead_of_the_never_list_that_holds_its_subnet(self):
        accept = self.lines.index(f"ip daddr {TOPO.runner} tcp dport {RUNNER_PORT} accept")
        never = next(i for i, l in enumerate(self.lines) if l.startswith("ip daddr @never4"))
        self.assertLess(accept, never)
        plan = compile_plan(concrete_manifest(), PINS, reserved=TOPO.reserved)
        self.assertTrue(set(TOPO.reserved) <= set(plan.nets.never))

    def test_no_rule_matches_an_interface_name_other_than_loopback(self):
        self.assertEqual({l.split('"')[1] for l in self.lines if "ifname" in l}, {"lo"})

    def test_a_scope_cannot_reach_the_gate_or_the_runner_through_the_egress_network(self):
        from scope.plan import PlanError
        for ip in (TOPO.router, TOPO.egress_gate, TOPO.runner):
            pins = {**PINS, next(iter(PINS)): frozenset({ip})}
            with self.assertRaisesRegex(PlanError, "no scope may reach"):
                compile_plan(concrete_manifest(), pins, reserved=TOPO.reserved)


def addrs(**ifaces):
    return json.dumps([
        {"ifname": name, "addr_info": [{"family": "inet", "local": ip, "prefixlen": 24} for ip in ips]}
        for name, ips in ifaces.items()
    ])


class RouterClaim(unittest.TestCase):
    def test_the_interface_is_found_by_its_subnet_whatever_its_name(self):
        for first, second in (("eth0", "eth1"), ("eth1", "eth0")):
            shown = addrs(lo=["127.0.0.1"], **{first: [str(TOPO.egress_gate)], second: ["10.200.9.2"]})
            self.assertEqual(router.interface_on(shown, TOPO.egress), (first, frozenset({TOPO.egress_gate})))

    def test_no_interface_or_two_in_the_subnet_is_an_error_not_a_guess(self):
        with self.assertRaises(router.RouterError):
            router.interface_on(addrs(eth0=["10.200.9.2"]), TOPO.egress)
        with self.assertRaises(router.RouterError):
            router.interface_on(addrs(eth0=[str(TOPO.egress_gate)], eth1=[str(TOPO.router)]), TOPO.egress)

    def fake_run(self, shown):
        calls = []

        def run(cmd, **kw):
            calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, shown, "")
        return run, calls

    def test_claiming_adds_the_address_once_and_a_second_claim_changes_nothing(self):
        run, calls = self.fake_run(addrs(eth1=[str(TOPO.egress_gate)]))
        self.assertEqual(router.claim(TOPO.router, TOPO.egress, run), "eth1")
        self.assertEqual(calls[-1], ["ip", "addr", "add", f"{TOPO.router}/24", "dev", "eth1"])
        run, calls = self.fake_run(addrs(eth1=[str(TOPO.egress_gate), str(TOPO.router)]))
        router.claim(TOPO.router, TOPO.egress, run)
        self.assertEqual(len(calls), 1)


class HostFenceCommands(unittest.TestCase):
    @staticmethod
    def _binary(cmd):
        i = next(j for j, a in enumerate(cmd) if a in ("iptables", "ip6tables"))
        return cmd[i], cmd[i + 1]

    def fence(self, held, rootless=False):
        calls = []

        def run(cmd, **kw):
            calls.append(cmd)
            _binary, flag = self._binary(cmd)
            rc = 0 if flag != "-C" or held else 1
            return subprocess.CompletedProcess(cmd, rc, b"", b"")
        fence = HostFence(run, ("nsenter", "-t", "7", "-U", "-n", "--preserve-credentials") if rootless else ())
        return fence, calls

    def test_ensure_inserts_each_missing_rule_once_dispatching_both_binaries(self):
        fence, calls = self.fence(held=False)
        fence.ensure(TOPO.fence_rules)
        self.assertEqual([self._binary(c) for c in calls], [
            ("iptables", "-C"), ("iptables", "-I"), ("iptables", "-C"), ("iptables", "-I"),
            ("ip6tables", "-C"), ("ip6tables", "-I"), ("ip6tables", "-C"), ("ip6tables", "-I"),
        ])
        fence, calls = self.fence(held=True)
        fence.ensure(TOPO.fence_rules)
        self.assertEqual([self._binary(c)[1] for c in calls], ["-C"] * len(TOPO.fence_rules))

    def test_remove_drains_every_copy_of_every_rule_in_both_families(self):
        deletes: dict = {}

        def run(cmd, **kw):
            binary, flag = self._binary(cmd)
            key = (binary, tuple(cmd[cmd.index(flag) + 1:]))
            if flag == "-D":
                deletes[key] = deletes.get(key, 0) + 1
                return subprocess.CompletedProcess(cmd, 0, b"", b"")
            held = deletes.get(key, 0) < 2
            return subprocess.CompletedProcess(cmd, 0 if held else 1, b"", b"")
        HostFence(run).remove(TOPO.fence_rules)
        self.assertEqual(len(deletes), len(TOPO.fence_rules))
        self.assertEqual(set(deletes.values()), {2})

    def test_a_rootless_daemons_rules_are_reached_through_its_namespace(self):
        fence, calls = self.fence(held=True, rootless=True)
        fence.holds(TOPO.fence_rules)
        self.assertEqual(calls[0][:2], ["nsenter", "-t"])
        self.assertEqual(calls[0][calls[0].index("iptables"):][:3], ["iptables", "-C", "DOCKER-USER"])
        self.assertIn("ip6tables", [self._binary(c)[0] for c in calls])

    def test_a_failed_insert_is_an_error_not_a_silent_no_fence(self):
        def run(cmd, **kw):
            return subprocess.CompletedProcess(cmd, 1, b"", b"Permission denied")
        with self.assertRaisesRegex(DockerError, "Permission denied"):
            HostFence(run).ensure(TOPO.fence_rules)

    def test_for_daemon_reads_the_rootless_daemons_pid(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "dockerd-rootless").mkdir()
            (Path(tmp) / "dockerd-rootless" / "child_pid").write_text("4242\n")
            fence = HostFence.for_daemon(True, Path(tmp))
            self.assertEqual(fence._enter[:3], ("nsenter", "-t", "4242"))
        self.assertEqual(HostFence.for_daemon(False)._enter, ())


if __name__ == "__main__":
    unittest.main()
