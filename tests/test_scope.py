import json
import posixpath
import random
import sys
import unittest
from urllib.parse import unquote
from dataclasses import replace
from ipaddress import IPv4Address as IP, IPv4Network, IPv6Network
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from manifest.load import ManifestInvalid, load, parse  # noqa: E402
from scope.compile import compile_plan, required_hosts  # noqa: E402
from scope.model import ClientKind, Hostname, Layer, Mitm, Refuse, Splice, TargetClass, Verdict  # noqa: E402
from scope.never import NEVER_NETS  # noqa: E402
from scope.paths import Ambiguous, forward_target, normalize_path, path_matches  # noqa: E402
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
        ("fragment hides a dotdot", "/x#/../admin/y"),
        ("fragment after query", "/x?a=1#frag"),
        ("legacy %u escape", "/%u0061dmin/x"),
        ("legacy %U escape", "/%U0061dmin/x"),
        ("legacy %u escape behind one decode", "/%25u0061dmin/x"),
    ]

    FORWARDS = [
        ("plain", "/api/users", "/api/users"),
        ("case kept, query untouched", "/Api/Users?Id=1&x=%2e%2e", "/Api/Users?Id=1&x=%2e%2e"),
        ("semicolon dotdot resolved", "/admin/..;/x", "/x"),
        ("backslash dotdot resolved", "/admin/..\\x", "/x"),
        ("encoded backslash dotdot resolved", "/admin/..%5cx", "/x"),
        ("encoded semicolon dotdot resolved", "/admin/%2e%2e;/x", "/x"),
        ("encoded slash is a slash", "/a%2fb/c", "/a/b/c"),
        ("double encoded dots", "/%252e%252e/admin", "/admin"),
        ("param stripped", "/admin;jsessionid=1/x", "/admin/x"),
        ("trailing slash kept", "/a/b/../c/", "/a/c/"),
        ("root", "//", "/"),
        ("utf8 re-encoded", "/caf%c3%a9 x/y", "/caf%C3%A9%20x/y"),
        ("literal percent re-encoded", "/100%25", "/100%25"),
        ("empty query kept", "/a?", "/a?"),
    ]

    def test_forward_target_is_the_judged_path_and_survives_a_second_decode(self):
        for label, raw, want in self.FORWARDS:
            with self.subTest(label):
                got = forward_target(raw)
                self.assertEqual(got, want)
                self.assertEqual(normalize_path(got), normalize_path(raw))
                self.assertEqual(forward_target(got), got)

    def test_forward_target_refuses_what_normalize_path_refuses(self):
        for label, raw in self.AMBIGUOUS:
            with self.subTest(label):
                with self.assertRaises(Ambiguous):
                    forward_target(raw)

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


class ForwardedPathAgreesWithEveryLenientBackend(unittest.TestCase):
    """Whatever the decision allowed, no plausible backend reading of the path the proxy sends upstream reaches /admin."""

    TOKENS = ["/", "/", "admin", "ADMIN", "%2e", "%2E", "%2f", "%5c", "\\", ";", ".", "..", "%252e", "%252f", "%25255c",
              "%00", "%3f", "%23", "%20", "a", "%61", "%2561", ";a=b/", "/./", "/../", "%u002e", "%e2%80%8b", "%ef%bc%8f",
              "%c0%af", "%", "%25", "x"]

    @staticmethod
    def backend_views(target: str) -> set[str]:
        views = set()
        for rounds in range(4):
            path = target.split("?", 1)[0]
            try:
                for _ in range(rounds):
                    path = unquote(path, errors="strict")
            except UnicodeDecodeError:
                continue
            for fold in (False, True):
                p = path.replace("\\", "/") if fold else path
                for strip in (False, True):
                    q = "/".join(seg.split(";", 1)[0] for seg in p.split("/")) if strip else p
                    if "\x00" in q or "?" in q:
                        continue
                    n = posixpath.normpath(q)
                    views.add(("/" + n.lstrip("/")).lower())
        return views

    def test_seeded_random_targets(self):
        rng = random.Random(7)
        checked = 0
        for _ in range(4000):
            target = "/" + "".join(rng.choice(self.TOKENS) for _ in range(rng.randint(1, 7)))
            try:
                normalize_path(target)
                sent = forward_target(target)
            except Ambiguous:
                continue
            if path_matches("/admin/*", normalize_path(target)):
                continue
            checked += 1
            for view in self.backend_views(sent):
                self.assertFalse(path_matches("/admin/*", view), (target, sent, view))
        self.assertGreater(checked, 500)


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

    NEVER_PINS = ["172.17.0.1", "127.0.0.1", "127.255.255.254", "169.254.169.254", "169.254.0.1", "0.0.0.0", "0.1.2.3", "255.255.255.255",
                  "224.0.0.1", "239.255.255.250", "10.200.5.1", "10.200.5.77"]

    def test_refuses_a_pin_on_the_never_list_or_in_the_egress_subnet(self):
        reserved = [IPv4Network("10.200.5.0/24")]
        for bad in self.NEVER_PINS:
            for host in (H, Hostname("crt.sh"), Hostname("llm.vendor.example")):
                with self.subTest(pin=bad, host=host):
                    pins = {**PINS, host: frozenset({IP(bad)})}
                    with self.assertRaisesRegex(PlanError, "no scope may reach"):
                        compile_plan(concrete_manifest(), pins, reserved)

    def test_refuses_an_allow_entry_that_reaches_the_never_list(self):
        for cidr in ("169.254.0.0/16", "169.254.169.254/32", "0.0.0.0/0", "127.0.0.0/8", "127.0.0.1/32", "224.0.0.0/4",
                     "128.0.0.0/1", "10.200.5.0/25"):
            with self.subTest(cidr):
                m = concrete_manifest(scope__network__allow=[cidr, "app.acme.test"])
                with self.assertRaisesRegex(PlanError, "no scope may reach"):
                    compile_plan(m, PINS, [IPv4Network("10.200.5.0/24")])

    def test_a_deny_entry_may_name_the_never_list(self):
        m = concrete_manifest(scope__network__deny=["admin.acme.test", "169.254.0.0/16"])
        self.assertIn(IPv4Network("169.254.0.0/16"), [n for n, _ in compile_plan(m, PINS).nets.deny])

    def test_the_plan_carries_the_never_list_and_never_dials_it_even_when_governed(self):
        plan = example_plan()
        self.assertEqual(set(plan.nets.never), set(NEVER_NETS))
        self.assertEqual(ScopePlan.from_json(plan.to_json()).nets.never, plan.nets.never)
        open_plan = compile_plan(concrete_manifest(), {**PINS, H: frozenset({IP("127.0.0.1")})}, never=())
        for ip in ("127.0.0.1", "169.254.169.254", "224.0.0.9", "0.0.0.0"):
            with self.subTest(ip):
                v = plan.flow_verdict(IP(ip), 80, ClientKind.HTTP, None)
                self.assertIsInstance(v, Refuse)
                self.assertEqual(v.decision.rule.render(), "builtin:never_list")
        v = replace(open_plan, nets=replace(open_plan.nets, never=NEVER_NETS)).flow_verdict(IP("127.0.0.1"), 80, ClientKind.HTTP, None)
        self.assertEqual(v.decision.rule.render(), "builtin:never_list")

    def test_a_deny_hostname_becomes_deny_networks_at_its_pinned_addresses(self):
        pins = {**PINS, Hostname("admin.acme.test"): frozenset({IP("203.0.113.50"), IP("203.0.113.51")})}
        plan = compile_plan(concrete_manifest(), pins)
        denied = {str(n): r.pointer for n, r in plan.nets.deny}
        self.assertEqual(denied, {"203.0.113.50/32": "/scope/network/deny/0", "203.0.113.51/32": "/scope/network/deny/0"})
        self.assertEqual(plan.network_verdict(IP("203.0.113.50"), 9090).verdict, Verdict.BLOCK)
        self.assertEqual(plan.network_verdict(IP("203.0.113.52"), 9090).verdict, Verdict.ALLOW)

    def test_a_deny_hostname_that_does_not_resolve_is_enforced_by_name_only(self):
        pins = {h: v for h, v in PINS.items() if h != "admin.acme.test"}
        plan = compile_plan(concrete_manifest(), pins)
        self.assertEqual(plan.nets.deny, ())
        self.assertEqual(plan.dns_verdict(Hostname("admin.acme.test")).verdict, Verdict.BLOCK)

    def test_a_deny_hostname_on_an_app_address_is_left_to_the_proxy_and_on_another_allowed_host_is_refused(self):
        shared_app = {**PINS, Hostname("admin.acme.test"): PINS[H]}
        self.assertEqual(compile_plan(concrete_manifest(), shared_app).nets.deny, ())
        shared_osint = {**PINS, Hostname("admin.acme.test"): PINS[Hostname("crt.sh")]}
        with self.assertRaisesRegex(PlanError, "deny network"):
            compile_plan(concrete_manifest(), shared_osint)

    def test_governed_is_pins_times_ports(self):
        plan = example_plan()
        self.assertEqual(plan.nets.governed, {(APP_IP, 80), (APP_IP, 443)})


def verdict(plan, method, target, host=H, port=443, ip=APP_IP, override=()):
    return plan.request_verdict(host, port, method, target, dst_ip=ip, override_methods=override)


class RequestVerdictTable(unittest.TestCase):
    def setUp(self):
        self.plan = example_plan()

    ROWS = [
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
        ("semicolon dotdot out of deny", "GET", "/admin/..;/x", "allow", "/scope/app/0"),
        ("semicolon dotdot into deny", "GET", "/x/..;/admin/y", "block", "/scope/app/0/path_deny/0"),
        ("backslash dotdot into deny", "GET", "/x/..\\admin/y", "block", "/scope/app/0/path_deny/0"),
        ("encoded backslash dotdot into deny", "GET", "/x/..%5cadmin/y", "block", "/scope/app/0/path_deny/0"),
        ("fragment", "GET", "/x#/../admin/y", "block", "builtin:path_ambiguous"),
        ("legacy %u escape", "GET", "/%u0061dmin/x", "block", "builtin:path_ambiguous"),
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

    def test_source_is_local_or_a_dotted_ipv4_address(self):
        from scope.model import LOCAL, parse_source
        self.assertEqual((parse_source("local"), parse_source("10.201.5.7")), (LOCAL, "10.201.5.7"))
        for bad in ("", "10.201.5", "::1", "task-1", "10.201.5.7/24", "LOCAL"):
            with self.subTest(bad), self.assertRaises(ValueError):
                parse_source(bad)

    def test_scope_enums_equal_stream_enums(self):
        self.assertEqual({e.value for e in Layer}, FIELD_ENUMS[("scope.decision", "layer")])
        self.assertEqual({e.value for e in Verdict}, FIELD_ENUMS[("scope.decision", "verdict")])
        self.assertEqual({e.value for e in TargetClass}, FIELD_ENUMS[("scope.decision", "target")])


if __name__ == "__main__":
    unittest.main()


class EngagementIdReservedPrefixes(unittest.TestCase):
    def test_reserved_prefixes_are_refused(self):
        from scope.model import parse_engagement_id
        for bad in ("worker", "worker-1", "egress-net", "task-7", "taskfoo"):
            with self.assertRaises(ValueError):
                parse_engagement_id(bad)

    def test_ordinary_ids_pass(self):
        from scope.model import parse_engagement_id
        for ok in ("acme-2026-12", "wk-1", "eng-task7"):  # 'task' only reserved as a prefix
            self.assertEqual(str(parse_engagement_id(ok)), ok)
