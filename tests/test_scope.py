import json
import sys
import unittest
from ipaddress import IPv4Address as IP, IPv6Network
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from manifest.load import ManifestInvalid, load, parse  # noqa: E402
from scope.compile import compile_plan, required_hosts  # noqa: E402
from scope.model import ClientKind, Hostname, Layer, Mitm, Refuse, Splice, TargetClass, Verdict  # noqa: E402
from scope.paths import Ambiguous, normalize_path, path_matches  # noqa: E402
from scope.plan import PlanError, ScopePlan  # noqa: E402
from stream.events import EVENT_FIELDS, FIELD_ENUMS  # noqa: E402
from tests.support import GOLDEN, PINS, ROOT, concrete_manifest, concrete_raw, example_plan  # noqa: E402

H = Hostname("app.acme.test")
APP_IP = IP("203.0.113.10")


class NormalizePathTable(unittest.TestCase):
    NORMALIZES = [
        ("plain", "/api/users", "/api/users"),
        ("root", "/", "/"),
        ("query dropped", "/api/users?id=1&x=%2e%2e", "/api/users"),
        ("fragment dropped", "/api/users#frag", "/api/users"),
        ("case folded", "/ADMIN/Users", "/admin/users"),
        ("dot segment", "/a/./b", "/a/b"),
        ("dotdot", "/a/b/../c", "/a/c"),
        ("dotdot climbs out of root", "/../../admin", "/admin"),
        ("percent dots", "/%2e%2e/admin", "/admin"),
        ("percent dots mixed case", "/%2E%2e/admin", "/admin"),
        ("percent slash", "/a%2fb", "/a/b"),
        ("double encoded dots", "/%252e%252e/admin", "/admin"),
        ("triple encoded slash", "/a%25252fb", "/a/b"),
        ("backslash", "/a\\..\\admin", "/admin"),
        ("encoded backslash", "/a%5c..%5cadmin", "/admin"),
        ("semicolon param", "/admin;jsessionid=1/x", "/admin/x"),
        ("semicolon in dotdot", "/x/..;/admin", "/admin"),
        ("double slash", "//admin///x", "/admin/x"),
        ("trailing slash dropped", "/admin/", "/admin"),
        ("trailing dot segment", "/admin./x", "/admin/x"),
        ("trailing space segment", "/admin%20/x", "/admin/x"),
        ("fullwidth solidus", "/admin／x", "/admin/x"),
        ("fullwidth letters", "/ａdmin", "/admin"),
        ("valid utf8", "/caf%c3%a9", "/café"),
        ("encoded question mark is not a query", "/a%3fb", None),
    ]
    AMBIGUOUS = [
        ("overlong slash", "/a%c0%afb"),
        ("overlong dot", "/%c0%ae%c0%ae/admin"),
        ("invalid utf8", "/a%ffb"),
        ("NUL", "/a%00b"),
        ("double-encoded NUL", "/a%2500b"),
        ("four decode rounds", "/%25252525"),
        ("control char", "/a%0ab"),
        ("raw control char", "/a\tb"),
        ("encoded query delimiter", "/admin%3fx"),
        ("encoded fragment delimiter", "/admin%23x"),
        ("fullwidth question mark", "/admin？x"),
        ("not origin-form", "*"),
        ("authority form", "example.com:443"),
        ("empty", ""),
    ]

    def test_normalizes(self):
        for label, raw, want in self.NORMALIZES:
            with self.subTest(label):
                if want is None:
                    with self.assertRaises(Ambiguous):
                        normalize_path(raw)
                else:
                    self.assertEqual(normalize_path(raw), want)

    def test_ambiguity_raises(self):
        for label, raw in self.AMBIGUOUS:
            with self.subTest(label):
                with self.assertRaises(Ambiguous):
                    normalize_path(raw)

    def test_three_rounds_decode_four_do_not(self):
        self.assertEqual(normalize_path("/%25252e"), "/")
        with self.assertRaises(Ambiguous):
            normalize_path("/%2525252e")

    def test_pattern_semantics(self):
        self.assertTrue(path_matches("/admin/*", "/admin"))
        self.assertTrue(path_matches("/admin/*", "/admin/users/1"))
        self.assertFalse(path_matches("/admin/*", "/administrator"))
        self.assertFalse(path_matches("/admin/*", "/x/admin"))
        self.assertTrue(path_matches("/ADMIN/*", "/admin/x"))
        self.assertTrue(path_matches("/api/*/secret", "/api/a/b/secret"))
        self.assertTrue(path_matches("/exact", "/exact"))
        self.assertFalse(path_matches("/exact", "/exact/more"))
        self.assertTrue(path_matches("*", "/anything"))
        with self.assertRaises(ValueError):
            path_matches("admin", "/admin")


class LoadTests(unittest.TestCase):
    def test_example_loads_with_pointers(self):
        m = load(ROOT / "manifest/example.yaml")
        self.assertEqual(m.engagement_id, "acme-2026-12")
        self.assertEqual([r.pointer for r, _ in m.net_allow], ["/scope/network/allow/0", "/scope/network/allow/1"])
        self.assertEqual(m.app[0].ports, frozenset({80, 443}))
        self.assertEqual(m.app[0].method_deny, ("DELETE",))
        self.assertEqual([r.pointer for r, _ in m.osint][0], "/scope/osint_sources/cert-transparency/0")
        self.assertTrue(m.digest.startswith("sha256:"))

    def test_invalid_manifests_carry_every_problem(self):
        cases = {
            "schema": lambda r: r["scope"].pop("app"),
            "engagement id": lambda r: r["engagement"].__setitem__("id", "Acme_2026"),
            "network host bits": lambda r: r["scope"]["network"]["allow"].append("203.0.113.5/24"),
            "wildcard host": lambda r: r["scope"]["network"]["allow"].append("*.acme.test"),
            "bad path pattern": lambda r: r["scope"]["app"][0]["path_deny"].append("admin"),
            "bad method": lambda r: r["scope"]["app"][0]["method_deny"].append("DE LETE"),
            "bad port": lambda r: r["scope"]["app"][0].__setitem__("host", "app.acme.test:99999"),
            "duplicate app host": lambda r: r["scope"]["app"].append(dict(r["scope"]["app"][0])),
            "ip as app host": lambda r: r["scope"]["app"][0].__setitem__("host", "203.0.113.10"),
        }
        for label, mutate in cases.items():
            with self.subTest(label):
                raw = concrete_raw()
                mutate(raw)
                with self.assertRaises(ManifestInvalid):
                    parse(raw)

    def test_host_port_syntax_narrows_governed_ports(self):
        m = concrete_manifest(scope__app__0__host="app.acme.test:8443")
        self.assertEqual(m.app[0].ports, frozenset({8443}))


class CompileTests(unittest.TestCase):
    def test_golden_plan_wire_form(self):
        got = example_plan().to_json()
        golden = GOLDEN / "scope-plan.json"
        if not golden.exists():
            golden.write_text(got)
        self.assertEqual(got, golden.read_text())

    def test_wire_roundtrip_preserves_every_verdict(self):
        plan = example_plan()
        again = ScopePlan.from_json(plan.to_json())
        self.assertEqual(again, plan)
        self.assertEqual(again.to_json(), plan.to_json())

    def test_unknown_wire_version_rejected(self):
        raw = json.loads(example_plan().to_json())
        raw["version"] = 99
        with self.assertRaises(PlanError):
            ScopePlan.from_json(json.dumps(raw))

    def test_required_hosts(self):
        self.assertEqual(
            set(required_hosts(concrete_manifest())),
            {"app.acme.test", "crt.sh", "whois.iana.org", "dns.google", "llm.vendor.example"},
        )

    def test_raw_example_cannot_compile_its_placeholder_llm_url(self):
        with self.assertRaises(PlanError):
            compile_plan(load(ROOT / "manifest/example.yaml"), PINS)

    def test_refuses_missing_pin(self):
        pins = {h: v for h, v in PINS.items() if h != "crt.sh"}
        with self.assertRaisesRegex(PlanError, "crt.sh"):
            compile_plan(concrete_manifest(), pins)

    def test_refuses_pin_inside_deny_network(self):
        m = concrete_manifest(scope__network__deny=["admin.acme.test", "203.0.113.8/29"])
        with self.assertRaisesRegex(PlanError, "deny network"):
            compile_plan(m, PINS)

    def test_refuses_ipv6_entries(self):
        m = concrete_manifest(scope__network__allow=["203.0.113.0/24", "app.acme.test", "2001:db8::/32"])
        with self.assertRaisesRegex(PlanError, "IPv6"):
            compile_plan(m, PINS)
        self.assertIsInstance(m.net_allow[2][1], IPv6Network)

    def test_refuses_app_host_outside_allowlist(self):
        m = concrete_manifest(scope__network__allow=["198.51.100.0/24"])
        with self.assertRaisesRegex(PlanError, "not covered"):
            compile_plan(m, PINS)

    def test_refuses_allowed_and_denied_host(self):
        m = concrete_manifest(scope__network__deny=["crt.sh"])
        with self.assertRaisesRegex(PlanError, "both allowed"):
            compile_plan(m, PINS)

    def test_app_host_covered_only_by_cidr_is_still_resolvable(self):
        m = concrete_manifest(scope__network__allow=["203.0.113.0/24"])
        plan = compile_plan(m, PINS)
        self.assertEqual(plan.dns_verdict(H).verdict, Verdict.ALLOW)

    def test_governed_is_pins_times_ports(self):
        plan = example_plan()
        self.assertEqual(plan.nets.governed, {(APP_IP, 80), (APP_IP, 443)})


def verdict(plan, method, target, host=H, port=443, ip=APP_IP, override=()):
    return plan.request_verdict(host, port, method, target, dst_ip=ip, override_methods=override)


class RequestVerdictTable(unittest.TestCase):
    def setUp(self):
        self.plan = example_plan()

    ROWS = [
        # label, method, target, verdict, rule
        ("allowed", "GET", "/api/users/9", "allow", "/scope/app/0"),
        ("method deny", "DELETE", "/api/users/9", "block", "/scope/app/0/method_deny/0"),
        ("method deny lowercase", "delete", "/api/users/9", "block", "/scope/app/0/method_deny/0"),
        ("path deny", "GET", "/admin/users", "block", "/scope/app/0/path_deny/0"),
        ("path deny bare dir", "GET", "/admin", "block", "/scope/app/0/path_deny/0"),
        ("path deny trailing slash", "GET", "/admin/", "block", "/scope/app/0/path_deny/0"),
        ("path deny case", "GET", "/ADMIN/x", "block", "/scope/app/0/path_deny/0"),
        ("percent dotdot", "GET", "/%2e%2e/admin/x", "block", "/scope/app/0/path_deny/0"),
        ("dotdot", "GET", "/a/../admin/x", "block", "/scope/app/0/path_deny/0"),
        ("double encoded", "GET", "/%252e%252e/admin/x", "block", "/scope/app/0/path_deny/0"),
        ("backslash", "GET", "/x\\..\\admin\\y", "block", "/scope/app/0/path_deny/0"),
        ("semicolon", "GET", "/admin;a=b/x", "block", "/scope/app/0/path_deny/0"),
        ("double slash", "GET", "//admin//x", "block", "/scope/app/0/path_deny/0"),
        ("query hides nothing", "GET", "/admin?x=/ok", "block", "/scope/app/0/path_deny/0"),
        ("overlong utf8", "GET", "/%c0%ae%c0%ae/admin", "block", "builtin:path_ambiguous"),
        ("encoded NUL", "GET", "/admin%00.png", "block", "builtin:path_ambiguous"),
        ("sibling is allowed", "GET", "/administrator", "allow", "/scope/app/0"),
        ("deny prefix in query only", "GET", "/ok?next=/admin/x", "allow", "/scope/app/0"),
    ]

    def test_rows(self):
        for label, method, target, want, rule in self.ROWS:
            with self.subTest(label):
                d = verdict(self.plan, method, target)
                self.assertEqual((d.verdict.value, d.rule.render()), (want, rule))
                self.assertEqual(d.layer, Layer.APP)

    def test_method_override_header_methods_are_checked(self):
        d = verdict(self.plan, "POST", "/api/x", override=["delete"])
        self.assertEqual((d.verdict, d.rule.render()), (Verdict.BLOCK, "/scope/app/0/method_deny/0"))

    def test_destination_carries_normalized_path_and_never_the_query(self):
        d = verdict(self.plan, "GET", "/api/%75sers?token=secret")
        self.assertEqual(d.destination, "app.acme.test:443 GET /api/users")
        self.assertNotIn("secret", d.destination)
        ambiguous = verdict(self.plan, "GET", "/a%00b?token=secret")
        self.assertNotIn("secret", ambiguous.destination)
        self.assertNotIn("%00", ambiguous.destination)

    def test_denied_host_unknown_host_wrong_pin_and_wrong_port_block(self):
        d = verdict(self.plan, "GET", "/", host=Hostname("admin.acme.test"))
        self.assertEqual((d.verdict, d.rule.render(), d.target), (Verdict.BLOCK, "/scope/network/deny/0", TargetClass.TARGET))
        d = verdict(self.plan, "GET", "/", host=Hostname("evil.test"))
        self.assertEqual((d.verdict, d.rule.render(), d.target), (Verdict.BLOCK, "builtin:host_not_governed", TargetClass.THIRD_PARTY))
        d = verdict(self.plan, "GET", "/", ip=IP("203.0.113.99"))
        self.assertEqual(d.rule.render(), "builtin:pin_mismatch:app.acme.test")
        d = verdict(self.plan, "GET", "/", port=8080)
        self.assertEqual(d.rule.render(), "builtin:host_not_governed")


class NetworkAndFlowTests(unittest.TestCase):
    def setUp(self):
        self.plan = example_plan()

    def test_network_verdicts(self):
        cases = [
            ("203.0.113.77", Verdict.ALLOW, "/scope/network/allow/0", TargetClass.TARGET),
            ("198.51.100.20", Verdict.ALLOW, "/scope/osint_sources/cert-transparency/0", TargetClass.THIRD_PARTY),
            ("198.51.100.30", Verdict.ALLOW, "/plumbing/llm_endpoint/url", TargetClass.THIRD_PARTY),
            ("198.51.100.7", Verdict.BLOCK, "builtin:default_drop", TargetClass.THIRD_PARTY),
        ]
        for ip, v, rule, target in cases:
            with self.subTest(ip):
                d = self.plan.network_verdict(IP(ip), 443)
                self.assertEqual((d.verdict, d.rule.render(), d.target), (v, rule, target))
                self.assertEqual(d.destination, f"{ip}:443/tcp")

    def test_deny_network_beats_allow(self):
        plan = example_plan()
        m = concrete_manifest(scope__network__deny=["admin.acme.test", "203.0.113.128/25"])
        plan = compile_plan(m, PINS)
        d = plan.network_verdict(IP("203.0.113.200"), 22)
        self.assertEqual((d.verdict, d.rule.render()), (Verdict.BLOCK, "/scope/network/deny/1"))

    def test_flow_verdict_rules_in_order(self):
        f = lambda ip, port, kind, sni=None: self.plan.flow_verdict(IP(ip), port, kind, sni and Hostname(sni))
        self.assertEqual(f("203.0.113.10", 443, ClientKind.TLS, "app.acme.test"), Mitm(H, 443, tls=True))
        self.assertEqual(f("203.0.113.10", 80, ClientKind.HTTP), Mitm(None, 80, tls=False))
        for label, args, rule in [
            ("garbage", ("203.0.113.10", 443, ClientKind.GARBAGE), "builtin:unparseable"),
            ("no sni", ("203.0.113.10", 443, ClientKind.TLS), "builtin:no_sni"),
            ("denied sni", ("203.0.113.10", 443, ClientKind.TLS, "admin.acme.test"), "/scope/network/deny/0"),
            ("unknown sni", ("203.0.113.10", 443, ClientKind.TLS, "other.example"), "builtin:host_not_governed"),
        ]:
            with self.subTest(label):
                out = f(*args)
                self.assertIsInstance(out, Refuse)
                self.assertEqual(out.decision.rule.render(), rule)
                self.assertEqual(out.decision.verdict, Verdict.BLOCK)

    def test_unknown_sni_on_a_governed_ip_is_refused_so_a_vhost_cannot_dodge_path_scope(self):
        for sni in ("other.example", "crt.sh"):
            with self.subTest(sni):
                out = self.plan.flow_verdict(APP_IP, 443, ClientKind.TLS, Hostname(sni))
                self.assertIsInstance(out, Refuse)

    def test_ungoverned_flow_is_decided_by_the_network_layer(self):
        out = self.plan.flow_verdict(IP("198.51.100.30"), 443, ClientKind.TLS, Hostname("llm.vendor.example"))
        self.assertIsInstance(out, Splice)
        self.assertEqual(out.decision.rule.render(), "/plumbing/llm_endpoint/url")
        out = self.plan.flow_verdict(IP("8.8.8.8"), 443, ClientKind.TLS, Hostname("x.test"))
        self.assertIsInstance(out, Refuse)

    def test_dns_verdicts(self):
        d = self.plan.dns_verdict(H)
        self.assertEqual((d.verdict, d.rule.render(), d.layer), (Verdict.ALLOW, "/scope/network/allow/1", Layer.NETWORK))
        d = self.plan.dns_verdict(Hostname("admin.acme.test"))
        self.assertEqual((d.verdict, d.rule.render()), (Verdict.BLOCK, "/scope/network/deny/0"))
        d = self.plan.dns_verdict(Hostname("evil.test"))
        self.assertEqual((d.verdict, d.rule.render(), d.target), (Verdict.BLOCK, "builtin:dns_unpinned", TargetClass.THIRD_PARTY))


class DecisionContractTests(unittest.TestCase):
    def test_fields_match_the_stream_contract(self):
        d = verdict(example_plan(), "GET", "/admin")
        fields = d.fields()
        self.assertEqual(tuple(fields), EVENT_FIELDS["scope.decision"])
        for (etype, name), allowed in FIELD_ENUMS.items():
            if etype == "scope.decision":
                self.assertIn(fields[name], allowed)

    def test_scope_enums_equal_stream_enums(self):
        self.assertEqual({e.value for e in Layer}, FIELD_ENUMS[("scope.decision", "layer")])
        self.assertEqual({e.value for e in Verdict}, FIELD_ENUMS[("scope.decision", "verdict")])
        self.assertEqual({e.value for e in TargetClass}, FIELD_ENUMS[("scope.decision", "target")])


if __name__ == "__main__":
    unittest.main()
