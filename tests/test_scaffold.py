import copy
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from manifest import validate as mv  # noqa: E402
from oracle import oracle as orc  # noqa: E402
from stream.events import EventError, Emitter, hash_value, read_events  # noqa: E402

SPECS = orc.load_specs(ROOT / "oracle/match_specs.yaml")
KEY = orc.load_key(ROOT / "oracle/answer_key.yaml")
PROV = {"source": "t", "capability_id": "c", "derived_from": []}


class Stream:
    """Builds an in-memory run with explicit timestamps, through the real Emitter."""

    def __init__(self, run_id="00000000-0000-4000-8000-000000000001"):
        self.buf = io.StringIO()
        self.now = "2026-12-15T10:00:00-05:00"
        self.em = Emitter(self.buf, "eng", run_id=run_id, clock=lambda: self.now)

    def at(self, sec, type, actor="agent", **f):
        self.now = f"2026-12-15T10:00:{sec:02d}-05:00"
        self.em.emit(type, actor, **f)
        return self

    def template(self, sec, tid, consumes, version=1):
        return self.at(sec, "template.version", "system", template_id=tid, version=version,
                       consumes=consumes, produces=[], noise_cost=1, state_changing=False,
                       min_confidence=0.0, author="t", rationale="t")

    def fact(self, sec, fid, ftype, **attrs):
        return self.at(sec, "fact.added", "capability", fact_id=fid, fact_type=ftype,
                       match_attrs=attrs, value_hash=hash_value(fid), provenance=PROV, confidence=1.0)

    def retract(self, sec, fid):
        return self.at(sec, "fact.retracted", "system", fact_id=fid, reason="stale")

    def fire(self, sec, aid, tid, consumed, phase="confirm", version=1):
        return self.at(sec, "action.fired", template_id=tid, template_version=version,
                       action_id=aid, consumed_fact_ids=consumed, phase=phase, noise_cost=1)

    def events(self):
        return [json.loads(line) for line in self.buf.getvalue().splitlines()]

    def score(self, template=None):
        run = orc.score_run(self.events(), SPECS)
        if template:
            run.items = [i for i in run.items if i.template == template]
        return run


class ManifestTests(unittest.TestCase):
    def setUp(self):
        self.example = mv.load_manifest(ROOT / "manifest/example.yaml")

    def test_example_is_valid(self):
        self.assertEqual(mv.validate(self.example), [])

    def test_digest_is_stable_and_content_sensitive(self):
        d = mv.manifest_digest(self.example)
        self.assertEqual(d, mv.manifest_digest(copy.deepcopy(self.example)))
        changed = copy.deepcopy(self.example)
        changed["intensity"]["noise_ceiling"] = 121
        self.assertNotEqual(d, mv.manifest_digest(changed))

    def test_rejects_bad_manifests(self):
        cases = {
            "bad depth": lambda m: m["intensity"].__setitem__("exploitation_depth", "yolo"),
            "bad proof": lambda m: m["authorized"].__setitem__("proof", "real"),
            "missing section": lambda m: m.pop("measurement"),
            "typo field": lambda m: m["scope"].__setitem__("netwrok", {}),
            "wrong type": lambda m: m["plumbing"]["budgets"].__setitem__("tokens", "lots"),
            "end before start": lambda m: m["engagement"]["time_box"].__setitem__("end", "2026-12-01T00:00:00-05:00"),
        }
        for name, mutate in cases.items():
            with self.subTest(name):
                m = copy.deepcopy(self.example)
                mutate(m)
                self.assertNotEqual(mv.validate(m), [])

    def test_fallback_validator_agrees_with_example(self):
        schema = mv.load_schema()
        self.assertEqual(mv._fallback_errors(self.example, schema, schema, "$"), [])
        bad = copy.deepcopy(self.example)
        bad["intensity"]["exploitation_depth"] = "yolo"
        self.assertNotEqual(mv._fallback_errors(bad, schema, schema, "$"), [])

    def test_cli_prints_digest(self):
        out = subprocess.run([sys.executable, str(ROOT / "manifest/validate.py"), str(ROOT / "manifest/example.yaml")],
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0)
        self.assertIn("manifest_digest sha256:", out.stdout)


class EmitterTests(unittest.TestCase):
    def test_seq_is_monotonic_from_one_and_envelope_complete(self):
        s = Stream()
        for i in range(4):
            s.at(i, "run.start", "system", manifest_digest="m", image_digest="i")
        events = s.events()
        self.assertEqual([e["seq"] for e in events], [1, 2, 3, 4])
        for e in events:
            for key in ("event_id", "run_id", "engagement_id", "ts", "type", "actor"):
                self.assertIn(key, e)

    def test_rejects_unknown_type_actor_and_bad_fields_without_consuming_seq(self):
        s = Stream()
        with self.assertRaises(EventError):
            s.em.emit("fact.exploded", "agent")
        with self.assertRaises(EventError):
            s.em.emit("run.start", "intern", manifest_digest="m", image_digest="i")
        with self.assertRaises(EventError):
            s.em.emit("run.start", "system", manifest_digest="m")
        with self.assertRaises(EventError):
            s.em.emit("action.fired", "agent", action_id="a", template_id="t", template_version=1,
                      consumed_fact_ids=[], phase="exploit", noise_cost=1)
        s.at(1, "run.start", "system", manifest_digest="m", image_digest="i")
        self.assertEqual(s.events()[0]["seq"], 1)

    def test_envelope_keys_cannot_be_forged_through_fields(self):
        s = Stream()
        for forged in ({"seq": 999}, {"run_id": "x"}, {"event_id": "x"}, {"ts": "x"}):
            with self.assertRaises(EventError):
                s.em.emit("run.start", "system", manifest_digest="m", image_digest="i", **forged)
        s.at(1, "run.start", "system", manifest_digest="m", image_digest="i")
        self.assertEqual(s.events()[0]["seq"], 1)

    def test_write_failure_does_not_consume_a_seq(self):
        class FailOnce:
            def __init__(self): self.n = 0
            def write(self, _):
                self.n += 1
                if self.n == 2:
                    raise OSError("sink down")
            def flush(self): pass
        em = Emitter(FailOnce(), "eng", run_id="00000000-0000-4000-8000-00000000000c")
        self.assertEqual(em.emit("run.start", "system", manifest_digest="m", image_digest="i")["seq"], 1)
        with self.assertRaises(OSError):
            em.emit("run.end", "system", quiescence_reason="q", totals={})
        # the failed write must not have burned seq 2
        self.assertEqual(em.emit("run.end", "system", quiescence_reason="q", totals={})["seq"], 2)

    def test_reader_orders_by_run_then_seq_and_rejects_garbage(self):
        a, b = Stream("00000000-0000-4000-8000-00000000000a"), Stream("00000000-0000-4000-8000-00000000000b")
        for s in (a, b):
            s.at(1, "run.start", "system", manifest_digest="m", image_digest="i")
            s.at(1, "run.end", "system", quiescence_reason="q", totals={})
        lines = a.buf.getvalue().splitlines() + b.buf.getvalue().splitlines()
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "s.jsonl"
            p.write_text("\n".join(reversed(lines)) + "\n")
            got = [(e["run_id"][-1], e["seq"]) for e in read_events(p)]
            self.assertEqual(got, [("a", 1), ("a", 2), ("b", 1), ("b", 2)])
            p.write_text("not json\n")
            with self.assertRaises(EventError):
                read_events(p)

    def test_hash_is_sha256_hex_and_deterministic(self):
        self.assertEqual(hash_value("a"), "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb")
        self.assertEqual(len(hash_value("alice@acme.test")), 64)
        self.assertEqual(hash_value({"b": 1, "a": 2}), hash_value({"a": 2, "b": 1}))


class OracleFixtureTests(unittest.TestCase):
    def run_fixture(self, name):
        return orc.score_stream_file(ROOT / "fixtures" / name, SPECS, KEY)

    def test_miss_stream_scores_a_miss(self):
        r = self.run_fixture("miss_stream.jsonl")
        run = r["run"]
        self.assertGreater(run.miss_rate, 0)
        missed = [i.fact_ids for i in run.items if not i.covered]
        self.assertEqual(missed, [("f-email-3",)])
        self.assertEqual(run.eligible, 3)

    def test_covered_stream_is_fully_covered(self):
        run = self.run_fixture("covered_stream.jsonl")["run"]
        self.assertEqual(run.miss_rate, 0)
        late = [i for i in run.items if i.fact_ids == ("f-email-3",)][0]
        self.assertTrue(late.covered)
        self.assertEqual(late.lag_s, 2.0)

    def test_recall_and_discovery_find_seeded_items(self):
        for name in ("miss_stream.jsonl", "covered_stream.jsonl"):
            r = self.run_fixture(name)
            self.assertEqual(r["recall"]["recall"], 1.0)
            self.assertEqual(r["discovery"]["found"], ["app.acme.test", "api.acme.test"])
            self.assertEqual(r["discovery"]["missed"], ["203.0.113.10:8080"])

    def test_cli_gate_exit_codes(self):
        def run(name):
            return subprocess.run(
                [sys.executable, str(ROOT / "oracle/oracle.py"), "--stream", str(ROOT / "fixtures" / name),
                 "--specs", str(ROOT / "oracle/match_specs.yaml"), "--key", str(ROOT / "oracle/answer_key.yaml"),
                 "--max-miss-rate", "0"], capture_output=True, text=True)
        self.assertNotEqual(run("miss_stream.jsonl").returncode, 0)
        self.assertEqual(run("covered_stream.jsonl").returncode, 0)

    def test_fixtures_match_their_generator(self):
        before = {n: (ROOT / "fixtures" / n).read_bytes() for n in ("miss_stream.jsonl", "covered_stream.jsonl")}
        subprocess.run([sys.executable, str(ROOT / "fixtures/make_fixtures.py")], check=True)
        for n, content in before.items():
            self.assertEqual((ROOT / "fixtures" / n).read_bytes(), content)


class OracleSemanticsTests(unittest.TestCase):
    def test_characterize_fire_never_covers(self):
        s = Stream().template(1, "enum-usernames", ["email"]).fact(2, "e1", "email")
        s.fire(3, "a", "enum-usernames", ["e1"], phase="characterize")
        self.assertEqual(s.score().miss_rate, 1.0)

    def test_action_before_fact_does_not_cover_and_equal_ts_lags_zero(self):
        s = Stream().template(1, "enum-usernames", ["email"]).fact(5, "e1", "email")
        s.fire(5, "a", "enum-usernames", ["e1"])
        item = s.score().items[0]
        self.assertTrue(item.covered)
        self.assertEqual(item.lag_s, 0.0)
        early = Stream().template(1, "enum-usernames", ["email"]).fact(5, "e1", "email")
        early.fire(4, "a", "enum-usernames", ["e1"])
        self.assertFalse(early.score().items[0].covered)

    def test_must_consume_all_facts_of_the_item(self):
        s = (Stream().template(1, "cred-stuff", ["email", "login_endpoint"])
             .fact(2, "e1", "email").fact(3, "l1", "login_endpoint")
             .fire(4, "a", "cred-stuff", ["e1"]))
        self.assertEqual(s.score("cred-stuff").miss_rate, 1.0)
        s.fire(5, "b", "cred-stuff", ["e1", "l1"])
        self.assertEqual(s.score("cred-stuff").miss_rate, 0.0)

    def test_tuple_items_are_every_combination_built_as_facts_arrive(self):
        s = (Stream().template(1, "cred-stuff", ["email", "login_endpoint"])
             .fact(2, "e1", "email").fact(3, "e2", "email")
             .fact(4, "l1", "login_endpoint").fact(5, "l2", "login_endpoint"))
        ids = sorted(i.fact_ids for i in s.score("cred-stuff").items)
        self.assertEqual(ids, [("e1", "l1"), ("e1", "l2"), ("e2", "l1"), ("e2", "l2")])

    def test_predicate_filters_eligibility(self):
        s = (Stream().template(1, "idor-probe", ["endpoint"])
             .fact(2, "g", "endpoint", method="GET").fact(3, "p", "endpoint", method="POST"))
        self.assertEqual([i.fact_ids for i in s.score("idor-probe").items], [("g",)])

    def test_retracted_fact_is_not_eligible(self):
        s = (Stream().template(1, "enum-usernames", ["email"])
             .fact(2, "e1", "email").fact(3, "e2", "email").retract(4, "e2"))
        self.assertEqual([i.fact_ids for i in s.score().items], [("e1",)])

    def test_action_under_undeclared_template_version_does_not_cover(self):
        s = Stream().template(1, "enum-usernames", ["email"]).fact(2, "e1", "email")
        s.fire(3, "a", "enum-usernames", ["e1"], version=9)
        self.assertEqual(s.score().miss_rate, 1.0)

    def test_no_eligible_items_gives_no_rate(self):
        self.assertIsNone(Stream().template(1, "enum-usernames", ["email"]).score().miss_rate)

    def test_distribution_reports_mean_and_interval_over_runs(self):
        def run(i, covered):
            s = Stream(f"00000000-0000-4000-8000-00000000010{i}").template(1, "enum-usernames", ["email"])
            s.fact(2, "e1", "email").fact(3, "e2", "email")
            s.fire(4, "a", "enum-usernames", ["e1", "e2"] if covered else ["e1"])
            return s.score()
        runs = [run(i, covered=i % 2 == 0) for i in range(6)]
        summary = orc.summarize(runs)
        self.assertEqual(summary["miss_rate_per_run"], [0.0, 0.5, 0.0, 0.5, 0.0, 0.5])
        self.assertAlmostEqual(summary["miss_rate_mean"], 0.25)
        lo, hi = summary["miss_rate_ci95"]
        self.assertLessEqual(lo, 0.25)
        self.assertGreaterEqual(hi, 0.25)
        self.assertGreater(hi - lo, 0)


if __name__ == "__main__":
    unittest.main()
