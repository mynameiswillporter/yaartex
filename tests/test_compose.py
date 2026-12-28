import asyncio
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Address as IP
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from audit.protocol import grants  # noqa: E402
from audit.writer import FsyncSink, SequencedWriter  # noqa: E402
from compose import cli, lifecycle, secrets  # noqa: E402
from compose.effects import ServiceStatus  # noqa: E402
from compose.image import ProfileMissing  # noqa: E402
from compose.lifecycle import HostConfig, ProvisionError  # noqa: E402
from compose.spec import DOCKER_SOCK_IN_RUNNER, PROXY_UID, Layout, RenderError, build_stack_spec, render_deny_all, render_nft  # noqa: E402
from compose.topology import topology_for  # noqa: E402
from scope.model import PROXY_MARK, Hostname  # noqa: E402
from stream.events import read_events  # noqa: E402
from tests.support import GOLDEN, IMAGE, LLM_URL, PINS, ROOT, concrete_manifest, example_plan, make_profile  # noqa: E402

FIXED_LAYOUT = Layout(Path("/srv/artex/acme-2026-12"))
PLAIN_ENV = {"llm_url": LLM_URL, "engagement_id": "acme-2026-12"}
TOPO = topology_for("acme-2026-12")
RUNNER, WORKER, PROXY = ("sha256:" + c * 64 for c in "123")
BUNDLES = {"/etc/ssl/certs/ca-certificates.crt": "0123456789abcdef.pem"}


def fixed_spec(plan=None, profile=None, **kw):
    return build_stack_spec(plan or example_plan(), "acme-2026-12", profile or make_profile(), FIXED_LAYOUT,
                            artex_image="sha256:" + "ab" * 32, gate_image="artex-gate:test", bundle_sources=BUNDLES,
                            **{"plain_env": PLAIN_ENV, **kw})


def golden(case: unittest.TestCase, name: str, got: str):
    path = GOLDEN / name
    if not path.exists():
        path.write_text(got)
    case.assertEqual(got, path.read_text(), f"{name} drifted; delete the golden file to regenerate it after review")


class RenderedFiles(unittest.TestCase):
    def test_golden_files(self):
        spec = fixed_spec()
        for name, text in spec.files.items():
            with self.subTest(name):
                golden(self, f"stack-{name}", text)

    def test_rendering_is_deterministic(self):
        self.assertEqual(fixed_spec().spec_hash, fixed_spec().spec_hash)
        self.assertNotEqual(fixed_spec().spec_hash, fixed_spec(console_bind="0.0.0.0").spec_hash)

    def test_every_nft_log_prefix_names_a_manifest_line_or_builtin(self):
        text = render_nft(example_plan(), 8081, TOPO)
        prefixes = {line.split('prefix "')[1].split('"')[0] for line in text.splitlines() if "prefix" in line}
        self.assertIn("S:block:builtin:default_drop", prefixes)
        for p in prefixes:
            self.assertRegex(p, r"^[SF]:(allow|block):(/(scope|plumbing)/|builtin:)")

    def test_the_proxy_uid_must_differ_from_arteX_uid(self):
        with self.assertRaisesRegex(RenderError, "exempt"):
            fixed_spec(profile=replace(make_profile(), uid=PROXY_UID))

    def artex(self, **profile_edits):
        import yaml
        return yaml.safe_load(fixed_spec(profile=replace(make_profile(), **profile_edits)).compose_yaml)["services"]["artex"]

    def test_artex_is_pinned_to_the_profile_uid_which_is_never_the_exempt_one(self):
        self.assertEqual(self.artex()["user"], "10001:10001")
        self.assertEqual(self.artex(uid=4242)["user"], "4242:4242")
        self.assertNotEqual(self.artex()["user"].split(":")[0], str(PROXY_UID))

    def test_artex_keeps_only_the_capabilities_its_profile_adds_back(self):
        self.assertEqual(self.artex()["cap_drop"], ["ALL"])
        self.assertNotIn("cap_add", self.artex())
        self.assertEqual(self.artex(cap_add=("SETUID", "CHOWN"))["cap_add"], ["CHOWN", "SETUID"])

    def test_the_sandbox_and_turbo_env_are_pinned_whatever_the_profile_says(self):
        env = self.artex()["environment"]
        self.assertEqual((env["ARTEX_SANDBOX"], env["ARTEX_TURBO"]), ("required", "off"))
        self.assertEqual(self.artex(ca_env=("SSL_CERT_FILE",))["environment"]["ARTEX_SANDBOX"], "required")

    def test_profile_env_placeholders_are_filled_not_rendered_literally(self):
        env = self.artex(env={"ARTEX_LLM_URL": "{llm_url}", "ARTEX_LLM_MODEL": "{engagement_id}"})["environment"]
        self.assertEqual((env["ARTEX_LLM_URL"], env["ARTEX_LLM_MODEL"]), (LLM_URL, "acme-2026-12"))
        self.assertNotIn("{", fixed_spec().compose_yaml.replace("{}", ""))

    def test_a_profile_cannot_set_what_the_wrapper_pins_or_anything_off_the_allowlist(self):
        bad = {
            "env": [{"ARTEX_SANDBOX": "off"}, {"ARTEX_TURBO": "on"}, {"ARTEX_ALLOW_UNISOLATED": "1"}, {"ARTEX_DOCKER_SOCK": "/x"},
                    {"ARTEX_LANDLOCK": "off"}, {"HTTPS_PROXY": "http://evil"}, {"ARTEX_LLM_API_KEY": "inline"}],
            "secret_env": [{"ARTEX_SANDBOX": "off"}, {"ARTEX_TURBO": "on"}, {"LD_PRELOAD": "/x"}],
            "ca_env": [("ARTEX_SANDBOX",), ("LD_PRELOAD",)],
            "cap_add": [("NET_ADMIN",), ("NET_RAW",), ("SYS_ADMIN",), ("SETUID", "SYS_PTRACE")],
        }
        for field, values in bad.items():
            for value in values:
                with self.subTest(field=field, value=value):
                    with self.assertRaisesRegex(RenderError, "allowlist|pins"):
                        fixed_spec(profile=replace(make_profile(), **{field: value}))

    def test_profile_parsing_rejects_the_same_keys_before_any_provisioning(self):
        from compose.image import ProfileInvalid, parse_profile
        raw = {"digests": [IMAGE], "uid": 10001, "trust_bundles": ["/b"], "console_port": 8081,
               "postgres_image": "postgres@sha256:" + "cd" * 32, "postgres_app_password_secret": "db_password",
               "runner_image": RUNNER, "worker_image": WORKER, "egress_proxy_image": PROXY, "env": {"ARTEX_SANDBOX": "off"}}
        with self.assertRaises(ProfileInvalid):
            parse_profile(raw)
        parse_profile({**raw, "env": {"ARTEX_LLM_URL": "{llm_url}"}})

    def test_a_secret_placeholder_in_plain_env_is_an_error_not_a_leak(self):
        with self.assertRaisesRegex(RenderError, "may only use"):
            fixed_spec(profile=replace(make_profile(), env={"ARTEX_LLM_MODEL": "{db_password}"}))

    def test_postgres_runs_the_app_role_init_and_cannot_gain_privileges(self):
        import yaml
        doc = yaml.safe_load(fixed_spec().compose_yaml)
        pg = doc["services"]["postgres"]
        self.assertEqual(pg["security_opt"], ["no-new-privileges:true"])
        mount = next(v for v in pg["volumes"] if isinstance(v, dict))
        self.assertEqual((mount["target"], mount["read_only"]), ("/docker-entrypoint-initdb.d/pg-init-app-role.sh", True))
        init = fixed_spec().files["pg-init-app-role.sh"]
        self.assertIn("NOSUPERUSER", init)
        self.assertIn("NOCREATEROLE", init)
        self.assertNotIn("artex_admin", init)

    def test_the_gate_starts_only_after_the_audit_writer_is_healthy(self):
        import yaml
        doc = yaml.safe_load(fixed_spec().compose_yaml)
        self.assertEqual(doc["services"]["gate"]["depends_on"], {"audit-writer": {"condition": "service_healthy"}})
        self.assertIn("healthcheck", doc["services"]["audit-writer"])

    def test_postgres_authenticates_from_a_scram_only_file_whatever_the_volume_holds(self):
        import yaml
        spec = fixed_spec()
        pg = yaml.safe_load(spec.compose_yaml)["services"]["postgres"]
        hba = next(v for v in pg["volumes"] if isinstance(v, dict) and v["source"].endswith("/pg_hba.conf"))
        self.assertTrue(hba["read_only"])
        self.assertEqual(pg["command"][-2:], ["-c", f"hba_file={hba['target']}"])
        rules = [l.split() for l in spec.files["pg_hba.conf"].splitlines()]
        self.assertEqual(rules, [["local", "all", "all", "scram-sha-256"], ["host", "all", "all", "127.0.0.1/32", "scram-sha-256"]])

    def test_a_rule_id_too_long_for_nflog_is_refused_not_truncated(self):
        from manifest.load import parse
        from scope.compile import compile_plan
        from tests.support import concrete_raw
        osint = {**concrete_raw()["scope"]["osint_sources"], "k" * 60: ["extra.example"]}
        pins = {**PINS, Hostname("extra.example"): frozenset({IP("198.51.100.50")})}
        with self.assertRaisesRegex(RenderError, "too long"):
            render_nft(compile_plan(parse(concrete_raw(scope__osint_sources=osint)), pins), 8081, TOPO)

    def test_artex_has_no_capabilities_and_joins_the_gate_namespace(self):
        import yaml
        doc = yaml.safe_load(fixed_spec().compose_yaml)
        artex = doc["services"]["artex"]
        self.assertEqual((artex["network_mode"], artex["cap_drop"]), ("service:gate", ["ALL"]))
        self.assertNotIn("cap_add", artex)
        self.assertEqual(doc["services"]["audit-writer"]["network_mode"], "none")
        for volume in doc["services"]["artex"]["volumes"]:
            self.assertEqual(volume["read_only"], not volume["target"].startswith("/app/data"))
        self.assertNotIn("proxy", " ".join(v["source"] for v in artex["volumes"]))

    def test_only_the_broker_mounts_the_real_docker_socket_and_the_runner_mounts_the_filtered_one(self):
        import yaml
        real = "/host/real-docker.sock"
        services = yaml.safe_load(fixed_spec(docker_sock=Path(real)).compose_yaml)["services"]
        mounts_real = [name for name, svc in services.items()
                       if any(isinstance(v, dict) and v["source"] == real for v in svc.get("volumes", []))]
        self.assertEqual(mounts_real, ["broker"], "exactly one service may hold the real daemon socket")
        self.assertFalse(next(v for v in services["broker"]["volumes"] if v["source"] == real)["read_only"])
        runner = services["artex-runner"]["volumes"]
        self.assertFalse(any(v["source"] == real for v in runner), "the runner must not see the real socket")
        sock = next(v for v in runner if v["target"] == str(DOCKER_SOCK_IN_RUNNER))
        self.assertTrue(sock["source"].endswith("/run/broker-sock/docker.sock"))
        self.assertEqual(services["artex-runner"]["depends_on"]["broker"], {"condition": "service_healthy"})

    def test_the_audit_sockets_are_not_mounted_into_artex(self):
        import yaml
        doc = yaml.safe_load(fixed_spec().compose_yaml)
        self.assertFalse(any("/run" in v["source"] for v in doc["services"]["artex"]["volumes"]))
        gate_sources = [v["source"] for v in doc["services"]["gate"]["volumes"]]
        self.assertIn("/srv/artex/acme-2026-12/run/proxy", gate_sources)
        self.assertNotIn("/srv/artex/acme-2026-12/run/supervisor", gate_sources)


class NftNeverListAndUdp(unittest.TestCase):
    def setUp(self):
        self.lines = [l.strip() for l in render_nft(example_plan(), 8081, TOPO).splitlines()]

    def at(self, fragment: str) -> int:
        return next(i for i, l in enumerate(self.lines) if fragment in l)

    def test_never_list_and_udp_drop_come_before_every_allow(self):
        first_allow = self.at("ct state new log group 7 prefix \"S:allow:")
        proxy_allow = self.at(f"meta mark {PROXY_MARK:#x} ip daddr @allow4 accept")
        for fragment in ("ip daddr @never4", "meta l4proto udp"):
            self.assertLess(self.at(fragment), min(first_allow, proxy_allow), fragment)
        self.assertIn("drop", self.lines[self.at("ip daddr @never4")])
        self.assertIn("builtin:never_list", self.lines[self.at("ip daddr @never4")])
        self.assertIn("builtin:udp_drop", self.lines[self.at("meta l4proto udp")])

    def test_the_proxy_exemption_is_the_mark_and_no_rule_trusts_a_uid(self):
        text = "\n".join(self.lines)
        self.assertNotIn("skuid", text)
        self.assertEqual(text.count(f"meta mark {PROXY_MARK:#x}"), 3)
        self.assertIn(f"meta mark {PROXY_MARK:#x} return", self.lines[self.at("chain nat_out") + 2:])

    def test_the_never_set_holds_the_list_and_the_gateway(self):
        elements = next(l for l in self.lines if l.startswith("elements") and "169.254.0.0/16" in l)
        for net in ("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255", str(TOPO.wan_gateway)):
            self.assertIn(net, elements)

    def test_marked_proxy_flows_cannot_open_new_loopback_connections_but_replies_pass(self):
        drop = self.at(f"meta mark {PROXY_MARK:#x} ip daddr 127.0.0.0/8 ct state new")
        self.assertLess(drop, self.at('oifname "lo" accept'))

    def test_a_plan_without_the_never_list_or_allowing_the_gateway_is_not_rendered(self):
        from scope.compile import compile_plan
        bare = compile_plan(concrete_manifest(), PINS, never=())
        with self.assertRaisesRegex(RenderError, "never-list"):
            render_nft(bare, 8081, TOPO)
        plan = example_plan()
        with self.assertRaisesRegex(RenderError, "overlaps"):
            render_nft(plan, 8081, replace(TOPO, wan_gateway=IP("203.0.113.1")))


def userns_nft(*scripts: str):
    """Load rulesets into a throwaway rootless network namespace. None when the host does not allow it."""
    probe = subprocess.run(["unshare", "-Urn", "true"], capture_output=True)
    if probe.returncode != 0:
        return None
    with tempfile.TemporaryDirectory() as tmp:
        cmds = []
        for i, text in enumerate(scripts):
            path = Path(tmp) / f"{i}.nft"
            path.write_text(text)
            cmds.append(f"nft -f {path} && nft list ruleset")
        return subprocess.run(["unshare", "-Urn", "sh", "-c", " && ".join(cmds)], capture_output=True, text=True)


class NftLoadsInAKernel(unittest.TestCase):
    def test_rendered_ruleset_loads_and_deny_all_replaces_it_atomically(self):
        out = userns_nft(render_nft(example_plan(), 8081, TOPO), render_deny_all())
        if out is None:
            self.skipTest("rootless network namespaces are not available here")
        self.assertEqual(out.returncode, 0, out.stderr)
        first, second = out.stdout.split("table inet artex {")[1:3]
        self.assertIn("redirect to :15001", first)
        self.assertIn("S:allow:/scope/network/allow/0", first)
        self.assertEqual(first.count("policy drop"), 3)
        self.assertEqual(second.count("policy drop"), 3)
        self.assertIn("redirect to :5353", first)
        self.assertNotIn("redirect", second)
        self.assertNotIn("accept\n\t\tip daddr", second)


class FakeDocker:
    def __init__(self):
        self.calls, self.images = [], {}
        self.health = "healthy"
        self.is_rootless = False
        self.artex_running_polls = 2
        self.bundle = b"-----BEGIN CERTIFICATE-----\nimage-root\n-----END CERTIFICATE-----\n"

    def rootless(self): return self.is_rootless

    def image_id(self, ref):
        return self.images.get(ref, "sha256:img" if ref.startswith("artex-gate:") else None)

    def build(self, tag, context, dockerfile):
        self.calls.append(("build", tag))
        return "sha256:gate"

    def copy_from_image(self, ref, path):
        self.calls.append(("cp", ref, path))
        return self.bundle

    def up(self, f, services): self.calls.append(("up", tuple(services)))
    def create(self, f, service): self.calls.append(("create", service))
    def start(self, f, service): self.calls.append(("start", service))
    def stop(self, f, service): self.calls.append(("stop", service))
    def kill(self, f, service, sig): self.calls.append(("kill", service, sig))
    def down(self, f): self.calls.append(("down",))
    def remove_runner_made(self, egress_net, prefix): self.calls.append(("reap", egress_net, prefix))
    def force_remove(self, path, image): self.calls.append(("force_remove", path.name, image))

    def status(self, f, service):
        if service == "artex":
            if self.artex_running_polls > 0:
                self.artex_running_polls -= 1
                return ServiceStatus("running", "none")
            return ServiceStatus("exited", "none")
        return ServiceStatus("running", self.health)

    def names(self):
        return [c[0] for c in self.calls]


class FakeFence:
    def __init__(self): self.rules, self.calls = set(), []
    def ensure(self, rules): self.calls.append(("ensure", rules)); self.rules.update(rules)
    def remove(self, rules): self.calls.append(("remove", rules)); self.rules.difference_update(rules)


class ImageCopy(unittest.TestCase):
    def test_reading_a_file_out_of_an_image_removes_the_scratch_container_and_its_anonymous_volumes(self):
        import io
        import tarfile
        from compose.effects import Docker

        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            info = tarfile.TarInfo("bundle.pem")
            info.size = 3
            tar.addfile(info, io.BytesIO(b"pem"))
        calls = []

        def runner(cmd, **kw):
            calls.append(cmd[1:])
            out = {"create": b"cid\n", "cp": buf.getvalue()}.get(cmd[1], b"")
            return subprocess.CompletedProcess(cmd, 0, out, b"")

        self.assertEqual(Docker(runner).copy_from_image("img", "/x/bundle.pem"), b"pem")
        self.assertEqual(calls[-1], ["rm", "-fv", "cid"])


class FakeResolver:
    def __init__(self):
        self.answers = {h: ips for h, ips in PINS.items()}
        self.lookups = 0

    def resolve(self, host):
        self.lookups += 1
        return self.answers[host]


def write_manifest(tmp: Path, name="m.yaml", **edits) -> Path:
    import yaml
    from tests.support import concrete_raw
    path = tmp / name
    path.write_text(yaml.safe_dump(concrete_raw(**edits), sort_keys=False))
    return path


SUPPLIED = {"llm_api_key": "sk-test-key"}
NOW = datetime(2026, 12, 16, 12, tzinfo=timezone(timedelta(hours=-5)))


class ProvisionCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.home = self.dir / "home"
        profiles = self.dir / "profiles"
        profiles.mkdir()
        import yaml
        raw = {"digests": [IMAGE], "uid": 10001, "trust_bundles": ["/etc/ssl/certs/ca-certificates.crt"],
               "ca_env": ["SSL_CERT_FILE"], "env": {"ARTEX_LLM_URL": "{llm_url}"},
               "secret_env": {"DATABASE_URL": "postgres://{db_user}:{db_password}@127.0.0.1:5432/artex", "ARTEX_LLM_API_KEY": "{llm_api_key}"},
               "generated_secrets": ["db_password"], "supplied_secrets": ["llm_api_key"], "console_port": 8081,
               "postgres_image": "postgres@sha256:" + "cd" * 32, "postgres_app_password_secret": "db_password",
               "runner_image": RUNNER, "worker_image": WORKER, "egress_proxy_image": PROXY}
        (profiles / "test.yaml").write_text(yaml.safe_dump(raw))
        self.host = HostConfig(home=self.home, profile_dirs=(profiles,))
        self.docker, self.resolver, self.fence = FakeDocker(), FakeResolver(), FakeFence()
        self.docker.images[IMAGE] = "sha256:artex"
        self.manifest = write_manifest(self.dir)

    def provision(self, manifest=None, **kw):
        return lifecycle.provision(manifest or self.manifest, self.host, kw.pop("secrets", SUPPLIED), self.docker,
                                   self.fence, self.resolver, now=lambda: NOW, wait_s=0, sleep=lambda s: None, **kw)


class Provisioning(ProvisionCase):
    def test_provision_builds_everything_and_is_a_no_op_the_second_time(self):
        first = self.provision()
        self.assertTrue(first.changed)
        root = self.home / "acme-2026-12"
        for name in ("compose.yml", "config/rules.nft", "config/scope-plan.json", "config/deny-all.nft", "state.json",
                     "pins.json", "provision.json", "manifest.yaml", "ca/ca.crt", "leaf/app.acme.test.crt", "secrets/artex.env"):
            self.assertTrue((root / name).exists(), name)
        self.assertEqual(oct((root / "secrets/artex.env").stat().st_mode)[-3:], "600")
        self.assertEqual(oct((root / "ca/ca.key").stat().st_mode)[-3:], "600")
        self.assertIn("sk-test-key", (root / "secrets/artex.env").read_text())
        self.assertEqual([c for c in self.docker.calls if c[0] == "up"],
                         [("up", ("gate",)), ("up", tuple(lifecycle.SERVICES_UP))])
        self.assertEqual(self.fence.rules, set(TOPO.fence_rules))

        before = {p: p.read_bytes() for p in root.rglob("*") if p.is_file() and p.name != "ca.srl"}
        second = self.provision(secrets={})
        self.assertFalse(second.changed)
        self.assertEqual(second.engagement.spec_hash, first.engagement.spec_hash)
        self.assertEqual(self.docker.names().count("up"), 2)
        self.assertEqual(before, {p: p.read_bytes() for p in root.rglob("*") if p.is_file() and p.name != "ca.srl"})

    def test_the_audit_writer_runs_as_the_operator_uid_except_under_a_rootless_daemon_where_that_uid_is_root(self):
        import yaml
        for rootless, want in ((False, f"{os.getuid()}:{os.getgid()}"), (True, "0:0")):
            with self.subTest(rootless=rootless):
                self.docker.is_rootless = rootless
                self.provision()
                compose = yaml.safe_load((self.home / "acme-2026-12/compose.yml").read_text())
                self.assertEqual(compose["services"]["audit-writer"]["user"], want)

    def test_a_resolver_answer_on_the_never_list_or_the_egress_subnet_stops_provisioning_before_anything_starts(self):
        from scope.plan import PlanError
        for bad in ("169.254.169.254", "127.0.0.1", str(TOPO.wan_gateway), str(TOPO.router), str(TOPO.runner)):
            with self.subTest(bad):
                self.resolver.answers[Hostname("app.acme.test")] = frozenset({IP(bad)})
                with self.assertRaisesRegex(PlanError, "no scope may reach"):
                    self.provision()
                self.assertEqual(self.docker.names().count("up"), 0)
                shutil.rmtree(self.home)

    def test_provision_warns_when_the_network_allowlist_is_wider_than_the_app_hosts(self):
        def network_notes(*path):
            return [n for n in self.provision(*path).notes if n.startswith("scope.network")]

        notes = network_notes()
        self.assertEqual(len(notes), 1)
        self.assertIn("203.0.113.0/24", notes[0])
        self.assertIn("not path or method scoped", notes[0])
        narrow = write_manifest(self.dir, "narrow.yaml", scope__network__allow=["app.acme.test"])
        shutil.rmtree(self.home)
        self.assertEqual(network_notes(narrow), [])

    def test_a_deny_hostname_is_resolved_and_dropped_at_its_address(self):
        self.provision()
        rules = (self.home / "acme-2026-12/config/rules.nft").read_text()
        self.assertIn('ip daddr 203.0.113.50/32 log group 7 prefix "S:block:/scope/network/deny/0" drop', rules)

    def test_pins_are_frozen_at_first_provision(self):
        self.provision()
        self.resolver.answers[Hostname("app.acme.test")] = frozenset({IP("203.0.113.99")})
        self.provision()
        pins = json.loads((self.home / "acme-2026-12/pins.json").read_text())
        self.assertEqual(pins["app.acme.test"], ["203.0.113.10"])
        self.assertEqual(self.resolver.lookups, 6)

    def test_a_crash_before_the_stack_is_up_converges_on_rerun(self):
        self.docker.health = "starting"
        with self.assertRaisesRegex(ProvisionError, "unverified"):
            self.provision()
        state = json.loads((self.home / "acme-2026-12/state.json").read_text())
        self.assertEqual((state["phase"], state["manifest_digest"]), ("provisioning", concrete_manifest().digest))
        self.docker.health = "healthy"
        self.assertTrue(self.provision().changed)
        self.assertEqual(json.loads((self.home / "acme-2026-12/state.json").read_text())["phase"], "provisioned")

    def test_provision_warns_that_token_spend_and_noise_limits_are_not_enforced(self):
        def warnings(name, tokens, spend_usd, noise_ceiling):
            path = write_manifest(self.dir, f"{name}.yaml", engagement__id=name, plumbing__budgets__tokens=tokens,
                                  plumbing__budgets__spend_usd=spend_usd, intensity__noise_ceiling=noise_ceiling)
            notes = lifecycle.provision(path, self.host, SUPPLIED, self.docker, self.fence, self.resolver, now=lambda: NOW).notes
            return [n for n in notes if "NOT enforced" in n]

        self.assertEqual(warnings("only-wall-clock", 0, 0, 0), [])
        for name, limits, declared in (
            ("tokens", (5000, 0, 0), "plumbing.budgets.tokens=5000"),
            ("spend", (0, 2.5, 0), "plumbing.budgets.spend_usd=2.5"),
            ("noise", (0, 0, 60), "intensity.noise_ceiling=60"),
        ):
            with self.subTest(name):
                [warning] = warnings(name, *limits)
                self.assertIn(f"containment layer: {declared}. Only", warning)

    def test_provision_does_not_finish_while_only_postgres_is_unhealthy(self):
        original = self.docker.status
        self.docker.status = lambda f, service: ServiceStatus("running", "starting") if service == "postgres" else original(f, service)
        with self.assertRaisesRegex(ProvisionError, "Postgres"):
            self.provision()

    def test_a_crash_before_the_stack_is_up_keeps_the_one_manifest_guard(self):
        self.docker.health = "starting"
        with self.assertRaisesRegex(ProvisionError, "unverified"):
            self.provision()
        self.docker.health = "healthy"
        other = write_manifest(self.dir, "other.yaml", intensity__noise_ceiling=999)
        with self.assertRaisesRegex(ProvisionError, "a fresh instance per manifest"):
            self.provision(other)
        self.assertEqual(json.loads((self.home / "acme-2026-12/pins.json").read_text())["app.acme.test"], ["203.0.113.10"])

    def test_pins_with_no_manifest_binding_are_refused_not_reused(self):
        root = self.home / "acme-2026-12"
        root.mkdir(parents=True)
        (root / "pins.json").write_text("{}")
        with self.assertRaisesRegex(ProvisionError, "no manifest binding"):
            self.provision()

    def test_an_unfinished_provision_cannot_be_run_but_can_be_torn_down(self):
        self.docker.health = "starting"
        with self.assertRaises(ProvisionError):
            self.provision()
        eng = lifecycle.Engagement.open(self.host, "acme-2026-12")
        with self.assertRaisesRegex(ProvisionError, "not provisioned"):
            lifecycle.run(eng, self.docker, self.fence, sleep=lambda s: None)
        lifecycle.teardown(eng, self.docker, self.fence, self.dir / "ev")
        self.assertFalse((self.home / "acme-2026-12").exists())

    def test_secret_and_env_files_end_0600_even_after_a_stale_wider_temp_file(self):
        secrets_dir = self.home / "acme-2026-12/secrets"
        secrets_dir.mkdir(parents=True, mode=0o700)
        for stale in (".llm_api_key.tmp", ".db_password.tmp", ".artex.env.tmp"):
            (secrets_dir / stale).write_text("stale")
            (secrets_dir / stale).chmod(0o644)
        (secrets_dir / "llm_api_key").write_text(SUPPLIED["llm_api_key"])
        (secrets_dir / "llm_api_key").chmod(0o644)
        self.provision()
        for path in secrets_dir.iterdir():
            self.assertEqual(path.stat().st_mode & 0o777, 0o600, path.name)
        self.assertEqual(secrets_dir.stat().st_mode & 0o777, 0o700)
        self.assertEqual((secrets_dir / "llm_api_key").read_text(), SUPPLIED["llm_api_key"])

    def test_a_different_manifest_for_the_same_engagement_is_refused(self):
        self.provision()
        other = write_manifest(self.dir, "other.yaml", intensity__noise_ceiling=999)
        with self.assertRaisesRegex(ProvisionError, "a fresh instance per manifest"):
            self.provision(other)

    def test_refusals_happen_before_any_side_effect(self):
        with self.assertRaisesRegex(ProvisionError, "plumbing.artex_image"):
            self.provision(write_manifest(self.dir, "x.yaml", plumbing__artex_image="sha256:..."))
        with self.assertRaisesRegex(ProvisionError, "time box ended"):
            lifecycle.provision(self.manifest, self.host, SUPPLIED, self.docker, self.fence, self.resolver,
                                now=lambda: NOW + timedelta(days=30))
        self.assertEqual(self.docker.names(), [])

    def test_no_secret_value_reaches_the_rendered_stack_or_the_gate_config(self):
        self.provision()
        root = self.home / "acme-2026-12"
        secret_values = [(root / "secrets/db_password").read_text(), (root / "secrets/db_admin_password").read_text(),
                         SUPPLIED["llm_api_key"]]
        rendered = [root / "compose.yml", *(root / "config").iterdir(), root / "provision.json"]
        for path in rendered:
            for value in secret_values:
                self.assertNotIn(value, path.read_text(), path.name)

    def test_artex_gets_a_non_superuser_role_and_never_the_superuser_password(self):
        self.provision()
        secrets_dir = self.home / "acme-2026-12/secrets"
        admin, app = (secrets_dir / "db_admin_password").read_text(), (secrets_dir / "db_password").read_text()
        self.assertNotEqual(admin, app)
        artex_env, pg_env = (secrets_dir / "artex.env").read_text(), (secrets_dir / "postgres.env").read_text()
        self.assertIn(f"DATABASE_URL=postgres://artex_app:{app}@127.0.0.1:5432/artex", artex_env)
        for leaked in (admin, "artex_admin"):
            self.assertNotIn(leaked, artex_env)
        self.assertIn(f"POSTGRES_USER=artex_admin\n", pg_env)
        self.assertIn(f"POSTGRES_PASSWORD={admin}\n", pg_env)
        self.assertIn(f"ARTEX_APP_PASSWORD={app}\n", pg_env)
        self.assertIn("NOSUPERUSER", (self.home / "acme-2026-12/config/pg-init-app-role.sh").read_text())

    def test_a_profile_cannot_hand_artex_the_superuser_password(self):
        profile = replace(make_profile(), secret_env={"DATABASE_URL": "postgres://u:{db_admin_password}@h/d"})
        with self.assertRaises(KeyError):
            secrets.write_env_files(self.dir, profile, {"db_admin_password": "x", "db_password": "y", "llm_api_key": "k"})

    def test_image_must_be_present_and_profiled_and_secrets_supplied(self):
        self.docker.images.clear()
        with self.assertRaisesRegex(ProvisionError, "not present"):
            self.provision()
        self.docker.images[IMAGE] = "x"
        with self.assertRaisesRegex(secrets.SecretMissing, "llm_api_key"):
            self.provision(secrets={})
        unknown = write_manifest(self.dir, "u.yaml", plumbing__artex_image="sha256:" + "ee" * 32, engagement__id="other")
        self.docker.images["sha256:" + "ee" * 32] = "x"
        with self.assertRaises(ProfileMissing):
            self.provision(unknown)

    def test_the_bundle_overlay_is_the_images_own_bundle_plus_the_engagement_ca(self):
        self.provision()
        bundle = next((self.home / "acme-2026-12/bundles").glob("*.pem")).read_text()
        self.assertIn("image-root", bundle)
        self.assertIn(((self.home / "acme-2026-12/ca/ca.crt").read_text()).strip(), bundle)

    def test_secrets_are_generated_once_and_reused(self):
        self.provision()
        first = (self.home / "acme-2026-12/secrets/db_password").read_text()
        self.assertEqual(len(first), 48)
        self.provision()
        self.assertEqual((self.home / "acme-2026-12/secrets/db_password").read_text(), first)


@dataclass
class Clock:
    t: datetime
    step: timedelta = timedelta(minutes=1)

    def now(self):
        self.t += self.step
        return self.t


class WriterThread:
    """The real audit writer on its own loop, so the synchronous run() can talk to it."""

    def __init__(self, layout: Layout, digest: str):
        self.loop = asyncio.new_event_loop()
        self.writer = SequencedWriter("acme-2026-12", FsyncSink(layout.stream), grants(layout.run), digest)
        self.thread = threading.Thread(target=self._go, daemon=True)
        self.thread.start()
        for g in grants(layout.run):
            for _ in range(500):
                if g.socket.exists():
                    break
                threading.Event().wait(0.01)

    def _go(self):
        asyncio.set_event_loop(self.loop)
        self.task = self.loop.create_task(self.writer.serve())
        try:
            self.loop.run_until_complete(self.task)
        except BaseException:
            pass

    def close(self):
        if self.loop.is_closed():
            return
        self.loop.call_soon_threadsafe(self.task.cancel)
        self.thread.join(5)
        self.loop.close()


class RunAndTeardown(ProvisionCase):
    def setUp(self):
        super().setUp()
        self.eng = self.provision().engagement
        self.writer = WriterThread(self.eng.layout, self.eng.manifest_digest)
        self.addCleanup(self.writer.close)
        self.docker.calls.clear()

    def run_it(self, **kw):
        return lifecycle.run(self.eng, self.docker, self.fence, now=Clock(NOW).now, sleep=lambda s: None, **kw)

    def test_run_opens_supervises_and_closes_the_run_when_artex_exits(self):
        report = self.run_it()
        self.assertEqual(report.quiescence_reason, "artex_exit")
        self.assertEqual(self.docker.names(), ["start"])
        events = read_events(self.eng.layout.stream)
        self.assertEqual([e["type"] for e in events], ["run.start", "run.end"])
        self.assertEqual(events[0]["manifest_digest"], self.eng.manifest_digest)
        self.assertEqual(report.events, 1)

    def test_a_wall_clock_deadline_halts_the_gate_first_then_stops_artex(self):
        self.docker.artex_running_polls = 10_000
        report = lifecycle.run(self.eng, self.docker, self.fence, now=Clock(NOW, timedelta(hours=3)).now, sleep=lambda s: None)
        self.assertEqual(report.quiescence_reason, "deadline")
        self.assertEqual(self.docker.calls[1:], [("kill", "gate", "SIGUSR1"), ("stop", "artex")])

    def test_unhealthy_containment_stops_the_run(self):
        self.docker.artex_running_polls = 10_000
        polls = iter(range(100))
        original = self.docker.status

        def flaky(f, service):
            if service == "gate" and next(polls) > 1:
                return ServiceStatus("running", "unhealthy")
            return original(f, service)

        self.docker.status = flaky
        self.assertEqual(self.run_it().quiescence_reason, "containment_unhealthy")

    def test_run_refuses_to_start_when_the_gate_is_unhealthy(self):
        self.docker.health = "unhealthy"
        with self.assertRaisesRegex(ProvisionError, "not healthy"):
            self.run_it()
        self.assertNotIn("start", self.docker.names())

    def test_a_writer_for_another_manifest_refuses_the_run(self):
        self.writer.close()
        other = WriterThread(self.eng.layout, "sha256:" + "00" * 32)
        self.addCleanup(other.close)
        with self.assertRaisesRegex(ProvisionError, "cannot open the run"):
            self.run_it()
        self.assertNotIn("start", self.docker.names())

    def test_stop_closes_an_open_run(self):
        asyncio.run(lifecycle.EventClient(self.eng.layout.supervisor_socket).open_run(self.eng.manifest_digest, IMAGE))
        lifecycle.stop(self.eng, self.docker)
        self.assertEqual(self.docker.calls, [("kill", "gate", "SIGUSR1"), ("stop", "artex")])
        self.assertEqual([e["type"] for e in read_events(self.eng.layout.stream)], ["run.start", "run.end"])
        self.assertEqual(read_events(self.eng.layout.stream)[-1]["quiescence_reason"], "operator_stop")

    def test_teardown_refuses_without_an_evidence_dir_and_removes_nothing(self):
        with self.assertRaisesRegex(ProvisionError, "only copy"):
            lifecycle.teardown(self.eng, self.docker, self.fence, None)
        self.assertTrue(self.eng.layout.root.exists())
        self.assertEqual(self.docker.calls, [])

    def test_teardown_keeps_verified_evidence_removes_everything_else_and_can_rerun(self):
        self.run_it()
        evidence = self.dir / "evidence"
        kept = lifecycle.teardown(self.eng, self.docker, self.fence, evidence)
        self.assertEqual(sorted(p.name for p in kept), ["provision.json", "stream.jsonl"])
        self.assertEqual(len(read_events(evidence / "acme-2026-12/stream.jsonl")), 2)
        self.assertFalse(self.eng.layout.root.exists())
        self.assertEqual(self.docker.names(), ["start", "reap", "down", "force_remove"])
        self.assertEqual(self.fence.rules, set())
        lifecycle.teardown(self.eng, self.docker, self.fence, evidence)

    def open_a_run(self):
        asyncio.run(lifecycle.EventClient(self.eng.layout.supervisor_socket).open_run(self.eng.manifest_digest, IMAGE))

    def test_teardown_closes_an_open_run_before_the_stack_goes_down(self):
        self.open_a_run()
        lifecycle.teardown(self.eng, self.docker, self.fence, self.dir / "ev")
        events = read_events(self.dir / "ev/acme-2026-12/stream.jsonl")
        self.assertEqual([e["type"] for e in events], ["run.start", "run.end"])
        self.assertEqual(events[-1]["quiescence_reason"], "torn_down")
        self.assertEqual(self.docker.names(), ["reap", "down", "force_remove"])

    def test_teardown_with_an_open_run_it_cannot_close_refuses_and_removes_nothing(self):
        self.open_a_run()
        self.writer.close()
        with self.assertRaisesRegex(ProvisionError, "no run.end"):
            lifecycle.teardown(self.eng, self.docker, self.fence, self.dir / "ev")
        self.assertTrue(self.eng.layout.root.exists())
        self.assertEqual(self.docker.calls, [])
        self.assertFalse((self.dir / "ev").exists())

    def test_an_accepted_unclosed_run_is_written_beside_the_evidence(self):
        self.open_a_run()
        self.writer.close()
        lifecycle.teardown(self.eng, self.docker, self.fence, self.dir / "ev", accept_unclosed=True)
        run_id = read_events(self.dir / "ev/acme-2026-12/stream.jsonl")[0]["run_id"]
        self.assertEqual((self.dir / "ev/acme-2026-12/unclosed-runs.txt").read_text(), run_id + "\n")
        self.assertFalse(self.eng.layout.root.exists())

    def test_evidence_written_while_the_stack_goes_down_is_in_the_copy(self):
        self.run_it()
        stream = self.eng.layout.stream
        down = self.docker.down

        def down_then_flush(f):
            down(f)
            with open(stream, "a") as fh:
                fh.write(stream.read_text().splitlines()[-1] + "\n")

        self.docker.down = down_then_flush
        lifecycle.teardown(self.eng, self.docker, self.fence, self.dir / "ev")
        self.assertEqual(len((self.dir / "ev/acme-2026-12/stream.jsonl").read_text().splitlines()), 3)

    def test_a_second_engagement_with_the_same_id_never_overwrites_the_first_evidence(self):
        self.run_it()
        evidence = self.dir / "evidence"
        first = self.eng.layout.stream.read_text()
        lifecycle.teardown(self.eng, self.docker, self.fence, evidence)

        self.setUp()
        self.run_it()
        second = self.eng.layout.stream.read_text()
        self.assertNotEqual(first, second)
        kept = lifecycle.teardown(self.eng, self.docker, self.fence, evidence)

        self.assertEqual((evidence / "acme-2026-12/stream.jsonl").read_text(), first)
        self.assertEqual(kept[0].read_text(), second)
        self.assertNotEqual(kept[0].parent, evidence / "acme-2026-12")
        self.assertEqual(sorted(p.name for p in evidence.iterdir()), sorted(["acme-2026-12", kept[0].parent.name]))

    @unittest.skipIf(os.geteuid() == 0, "root can remove a read-only directory")
    def test_teardown_that_failed_after_the_copy_reuses_the_identical_evidence_on_rerun(self):
        self.run_it()
        evidence = self.dir / "evidence"
        locked = self.eng.layout.secrets
        locked.chmod(0o500)
        try:
            with self.assertRaises(ProvisionError):
                lifecycle.teardown(self.eng, self.docker, self.fence, evidence)
        finally:
            locked.chmod(0o700)
        lifecycle.teardown(self.eng, self.docker, self.fence, evidence)
        self.assertEqual([p.name for p in evidence.iterdir()], ["acme-2026-12"])
        self.assertFalse(self.eng.layout.root.exists())

    @unittest.skipIf(os.geteuid() == 0, "root can remove a read-only directory")
    def test_teardown_that_cannot_remove_the_secrets_fails_loudly_and_says_so(self):
        self.run_it()
        locked = self.eng.layout.secrets
        locked.chmod(0o500)
        try:
            with self.assertRaisesRegex(ProvisionError, "not fully removed.*secrets"):
                lifecycle.teardown(self.eng, self.docker, self.fence, self.dir / "evidence")
            self.assertTrue((locked / "db_password").exists())
        finally:
            locked.chmod(0o700)

    def test_status_reports_each_service(self):
        report = lifecycle.status(self.eng, self.docker)
        self.assertEqual(report.phase, "provisioned")
        self.assertEqual(report.services["gate"], "running/healthy")


class Cli(unittest.TestCase):
    def test_scope_explain_prints_the_decision_and_exits_by_verdict(self):
        import contextlib
        import io
        rows = [("DELETE", "https://app.acme.test/api/users/9", 1, "method_deny/0"),
                ("GET", "https://app.acme.test/%2e%2e/admin/x", 1, "path_deny/0"),
                ("GET", "https://app.acme.test/ok", 0, "/scope/app/0")]
        for method, url, rc, needle in rows:
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli.main(["--home", "/nonexistent", "scope", "explain", str(ROOT / "manifest/example.yaml"), method, url])
            self.assertEqual((code, needle in out.getvalue()), (rc, True), out.getvalue() + err.getvalue())

    def test_errors_exit_2_with_a_message(self):
        import contextlib
        import io
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = cli.main(["--home", "/nonexistent", "status", "nope"])
        self.assertEqual(code, 2)
        self.assertIn("not provisioned", err.getvalue())

    def test_explain_uses_supplied_pins(self):
        with tempfile.TemporaryDirectory() as tmp:
            pins = Path(tmp) / "pins.json"
            pins.write_text(json.dumps({h: sorted(map(str, ips)) for h, ips in PINS.items()}))
            plan, note = cli.plan_for_explain(concrete_manifest(), pins, Path(tmp) / "none.json")
            self.assertEqual(note, "")
            self.assertEqual(plan.pins["app.acme.test"], frozenset({IP("203.0.113.10")}))


class Structure(unittest.TestCase):
    def test_import_direction(self):
        import ast
        allowed = {
            "scope": {"scope", "manifest"},
            "manifest": {"manifest", "scope"},
            "audit": {"audit", "stream"},
            "proxy": {"proxy", "scope", "audit", "stream"},
            "compose": {"compose", "scope", "manifest", "audit", "stream"},
        }
        offenders = []
        for pkg, ok in allowed.items():
            for path in (ROOT / pkg).rglob("*.py"):
                for node in ast.walk(ast.parse(path.read_text())):
                    mods = [node.module] if isinstance(node, ast.ImportFrom) and node.module else \
                        [a.name for a in node.names] if isinstance(node, ast.Import) else []
                    for mod in mods:
                        top = mod.split(".")[0]
                        if top in allowed and top not in ok:
                            offenders.append(f"{path.relative_to(ROOT)} imports {mod}")
        self.assertEqual(offenders, [])


if __name__ == "__main__":
    unittest.main()
