import ast
import asyncio
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from audit.client import AuditUnavailable, EventClient  # noqa: E402
from audit.protocol import ADAPTER_ACTORS, EventDraft, ProtocolError, grants  # noqa: E402
from audit.writer import FsyncSink, SequencedWriter, WriterFailed  # noqa: E402
from stream.events import ACTORS, ENVELOPE, EVENT_FIELDS, read_events  # noqa: E402
from tests.support import ROOT  # noqa: E402

DIGEST = "sha256:" + "11" * 32
IMAGE = "sha256:" + "22" * 32
DECISION = {"destination": "app.acme.test:443 GET /x", "target": "target", "layer": "app", "verdict": "allow", "rule": "/scope/app/0", "source": "local"}


def decision() -> EventDraft:
    return EventDraft("scope.decision", "system", DECISION)


class CountingSink(FsyncSink):
    commits = 0

    def commit(self):
        type(self).commits += 1
        super().commit()


class FailingWrite(FsyncSink):
    def write(self, text):
        raise OSError("disk full")


class FailingFsync(FsyncSink):
    def commit(self):
        raise OSError("fsync failed")


class WriterCase(unittest.IsolatedAsyncioTestCase):
    sink_cls = FsyncSink

    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.sink_path = self.dir / "stream.jsonl"
        self.grants = grants(self.dir / "sock")
        self.writer = SequencedWriter("acme-2026-12", self.sink_cls(self.sink_path), self.grants, DIGEST)
        self.task = asyncio.create_task(self.writer.serve())
        for g in self.grants:
            for _ in range(200):
                if g.socket.exists():
                    break
                await asyncio.sleep(0.01)
        by = {g.name: EventClient(g.socket, timeout_s=15) for g in self.grants}
        self.proxy, self.adapter, self.supervisor = by["proxy"], by["adapter"], by["supervisor"]

    async def asyncTearDown(self):
        self.task.cancel()
        try:
            await self.task
        except (asyncio.CancelledError, WriterFailed):
            pass
        self.tmp.cleanup()

    def stream(self):
        return read_events(self.sink_path)


class RoundTrip(WriterCase):
    async def test_acked_events_are_in_the_file_with_monotonic_seq(self):
        start = await self.supervisor.open_run(DIGEST, IMAGE)
        self.assertEqual(start.seq, 1)
        acks = [await self.proxy.submit(decision()) for _ in range(3)]
        self.assertEqual([a.seq for a in acks], [2, 3, 4])
        end = await self.supervisor.close_run("artex_exit")
        events = self.stream()
        self.assertEqual([e["seq"] for e in events], [1, 2, 3, 4, 5])
        self.assertEqual(len({e["run_id"] for e in events}), 1)
        self.assertEqual(events[-1]["totals"], {"events": 4, "by_type": {"run.start": 1, "scope.decision": 3}})
        self.assertEqual(end.event["quiescence_reason"], "artex_exit")

    async def test_concurrent_producers_get_unique_contiguous_seqs(self):
        await self.supervisor.open_run(DIGEST, IMAGE)
        acks = await asyncio.gather(*(self.proxy.submit(decision()) for _ in range(40)))
        seqs = sorted(a.seq for a in acks)
        self.assertEqual(seqs, list(range(2, 42)))
        self.assertEqual([e["seq"] for e in self.stream()], list(range(1, 42)))

    async def test_a_new_run_after_close_restarts_seq_under_a_new_run_id(self):
        await self.supervisor.open_run(DIGEST, IMAGE)
        await self.supervisor.close_run("done")
        again = await self.supervisor.open_run(DIGEST, IMAGE)
        self.assertEqual(again.seq, 1)
        self.assertEqual(len({e["run_id"] for e in self.stream()}), 2)

    async def test_ack_means_durable_after_a_restart_of_the_reader(self):
        await self.supervisor.open_run(DIGEST, IMAGE)
        ack = await self.proxy.submit(decision())
        lines = self.sink_path.read_text().splitlines()
        self.assertEqual(json.loads(lines[-1])["event_id"], ack.event["event_id"])


class Authority(WriterCase):
    async def test_grants_restrict_producer_type_and_actor(self):
        await self.supervisor.open_run(DIGEST, IMAGE)
        fact = EventDraft("fact.retracted", "agent", {"fact_id": "f1", "reason": "r"})
        with self.assertRaises(AuditUnavailable):
            await self.proxy.submit(fact)
        await self.adapter.submit(fact)
        with self.assertRaises(AuditUnavailable):
            await self.adapter.submit(decision())
        with self.assertRaises(AuditUnavailable):
            await self.proxy.submit(EventDraft("scope.decision", "agent", DECISION))

    async def test_the_adapter_cannot_stamp_operator_or_system_on_any_type(self):
        await self.supervisor.open_run(DIGEST, IMAGE)
        for etype, actors in ADAPTER_ACTORS.items():
            for actor in sorted(ACTORS - actors):
                with self.subTest(etype=etype, actor=actor):
                    with self.assertRaisesRegex(AuditUnavailable, "may not submit"):
                        await self.adapter._call({"op": "submit", "type": etype, "actor": actor, "fields": dict.fromkeys(EVENT_FIELDS[etype], "x")})
        for etype, actors in ADAPTER_ACTORS.items():
            self.assertFalse({"operator", "system"} & actors, etype)
        self.assertEqual(self.stream()[-1]["type"], "run.start")

    async def test_only_the_supervisor_controls_the_run_and_run_events_are_not_submittable(self):
        with self.assertRaises(AuditUnavailable):
            await self.proxy.open_run(DIGEST, IMAGE)
        await self.supervisor.open_run(DIGEST, IMAGE)
        with self.assertRaises(AuditUnavailable):
            await self.supervisor.submit(EventDraft("run.end", "system", {"quiescence_reason": "x", "totals": {}}))

    async def test_no_event_without_an_open_run(self):
        with self.assertRaises(AuditUnavailable):
            await self.proxy.submit(decision())
        await self.supervisor.open_run(DIGEST, IMAGE)
        await self.supervisor.close_run("done")
        with self.assertRaises(AuditUnavailable):
            await self.proxy.submit(decision())

    async def test_open_run_refuses_a_digest_other_than_the_provisioned_one(self):
        with self.assertRaisesRegex(AuditUnavailable, "provisioned digest"):
            await self.supervisor.open_run("sha256:" + "99" * 32, IMAGE)
        self.assertEqual(self.sink_path.read_text(), "")

    async def test_a_second_open_is_refused_while_a_run_is_open(self):
        await self.supervisor.open_run(DIGEST, IMAGE)
        with self.assertRaises(AuditUnavailable):
            await self.supervisor.open_run(DIGEST, IMAGE)

    async def test_envelope_keys_in_a_raw_frame_are_rejected_and_burn_no_seq(self):
        await self.supervisor.open_run(DIGEST, IMAGE)
        for forged in ("seq", "run_id", "ts", "event_id", "engagement_id", "type", "actor"):
            frame = {"op": "submit", "type": "scope.decision", "actor": "system", "fields": {**DECISION, forged: "x"}}
            with self.subTest(forged):
                with self.assertRaises(AuditUnavailable):
                    await self.proxy._call(frame)
        self.assertEqual((await self.proxy.submit(decision())).seq, 2)
        self.assertEqual([e["seq"] for e in self.stream()], [1, 2])

    async def test_a_field_named_like_an_argument_is_an_error_ack_and_not_a_crash(self):
        await self.supervisor.open_run(DIGEST, IMAGE)
        for name in ("type", "actor", "self"):
            frame = {"op": "submit", "type": "scope.decision", "actor": "system", "fields": {**DECISION, name: "x"}}
            with self.subTest(name):
                with self.assertRaisesRegex(AuditUnavailable, "EventError"):
                    await self.proxy._call(frame)
        self.assertEqual((await self.proxy.submit(decision())).seq, 2)

    async def test_a_non_serializable_field_raises_audit_unavailable_not_typeerror(self):
        await self.supervisor.open_run(DIGEST, IMAGE)
        with self.assertRaises(AuditUnavailable):
            await self.adapter.submit(EventDraft("defender.event", "agent", {"kind": "waf_block", "source": b"raw"}))
        self.assertEqual((await self.adapter.submit(EventDraft("defender.event", "agent", {"kind": "waf_block", "source": "ok"}))).seq, 2)

    async def test_malformed_frames_do_not_stop_the_writer(self):
        await self.supervisor.open_run(DIGEST, IMAGE)
        reader, writer = await asyncio.open_unix_connection(str(self.grants[0].socket))
        writer.write(b"not json\n")
        await writer.drain()
        self.assertFalse(json.loads(await reader.readline())["ok"])
        writer.close()
        self.assertEqual((await self.proxy.submit(decision())).seq, 2)


class DraftType(unittest.TestCase):
    def test_a_draft_cannot_carry_envelope_keys_or_wrong_fields(self):
        for key in ENVELOPE:
            with self.assertRaises(ProtocolError):
                EventDraft("scope.decision", "system", {**DECISION, key: "x"})
        with self.assertRaises(ProtocolError):
            EventDraft("scope.decision", "system", {"destination": "x"})
        with self.assertRaises(ProtocolError):
            EventDraft("nope", "system", {})
        with self.assertRaises(ProtocolError):
            EventDraft("scope.decision", "root", DECISION)

    def test_every_event_type_is_assigned_to_exactly_one_producer(self):
        owners: dict[str, list[str]] = {}
        for g in grants(Path("/x")):
            for etype in g.allowed:
                owners.setdefault(etype, []).append(g.name)
        self.assertEqual(set(owners), set(EVENT_FIELDS))
        self.assertEqual({t: o for t, o in owners.items() if len(o) != 1}, {})

    def test_a_producer_socket_per_producer_in_its_own_directory(self):
        sockets = [g.socket for g in grants(Path("/s"))]
        self.assertEqual(len({s.parent for s in sockets}), len(sockets))


class GroupCommit(WriterCase):
    sink_cls = CountingSink

    async def test_a_burst_of_submits_shares_fsyncs(self):
        CountingSink.commits = 0
        await self.supervisor.open_run(DIGEST, IMAGE)
        await asyncio.gather(*(self.proxy.submit(decision()) for _ in range(40)))
        self.assertLess(CountingSink.commits, 41)


class WriteFailure(WriterCase):
    sink_cls = FailingWrite

    async def test_a_forced_write_failure_makes_submit_raise_and_stays_failed(self):
        with self.assertRaises(AuditUnavailable):
            await self.supervisor.open_run(DIGEST, IMAGE)
        for _ in range(3):
            with self.assertRaises(AuditUnavailable):
                await self.proxy.submit(decision())
        with self.assertRaises(WriterFailed):
            await self.task


class FsyncFailure(WriterCase):
    sink_cls = FailingFsync

    async def test_a_forced_fsync_failure_denies_the_ack_that_was_not_durable(self):
        with self.assertRaises(AuditUnavailable):
            await self.supervisor.open_run(DIGEST, IMAGE)
        with self.assertRaises(WriterFailed):
            await self.task


class FailingCommitAnyError(FsyncSink):
    def commit(self):
        raise RuntimeError("not an OSError")


class AnyCommitFailure(WriterCase):
    sink_cls = FailingCommitAnyError

    async def test_a_non_oserror_commit_failure_fails_the_writer_and_refuses_later_submits(self):
        with self.assertRaises(AuditUnavailable):
            await self.supervisor.open_run(DIGEST, IMAGE)
        with self.assertRaises(WriterFailed):
            await self.task
        self.assertEqual(self.writer.state.value, "failed")
        with self.assertRaises(AuditUnavailable):
            await self.proxy.submit(decision())


class NoWriter(unittest.IsolatedAsyncioTestCase):
    async def test_no_writer_listening_raises_audit_unavailable(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(AuditUnavailable):
                await EventClient(Path(tmp) / "nobody.sock", timeout_s=0.2).submit(decision())


class Structure(unittest.TestCase):
    def test_only_the_writer_imports_emitter(self):
        offenders = []
        for pkg in ("scope", "manifest", "audit", "proxy", "compose"):
            for path in (ROOT / pkg).rglob("*.py"):
                if path == ROOT / "audit/writer.py":
                    continue
                for node in ast.walk(ast.parse(path.read_text())):
                    names = []
                    if isinstance(node, ast.ImportFrom):
                        names = [a.name for a in node.names]
                    elif isinstance(node, ast.Import):
                        names = [a.name for a in node.names]
                    if "Emitter" in names:
                        offenders.append(str(path.relative_to(ROOT)))
        self.assertEqual(offenders, [])


if __name__ == "__main__":
    unittest.main()
