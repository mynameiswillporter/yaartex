"""Unit 2 of the T2 broker: the resolver against a fake daemon socket, and the service shell (accept loop, record-then-
act, the total Verdict switch, hijack splice, the boundary guards, and the audit halt) driven end to end over real unix
sockets with a stub standing in for dockerd."""
from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from audit.client import AuditUnavailable  # noqa: E402
from audit.protocol import Stamped  # noqa: E402
from broker.contract import Facts, Refuse, check_facts  # noqa: E402
from broker.policy import ContainerId  # noqa: E402
from broker.resolve import Resolver  # noqa: E402
from broker import service  # noqa: E402
from broker.service import BrokerDeps, BrokerLog, assert_stream_buffer_attr, serve_request  # noqa: E402
from proxy.decisions import CONSECUTIVE_FAILURES_BEFORE_HALT  # noqa: E402

from tests.test_broker import GOLDEN, golden, plan_for  # noqa: E402

GOLDEN_ID = "1de01b5b23788d4a1b1dc197730d55b1518125ab77f828c35e20b71e613cb55f"


def _inspect(labels: dict, host_over: dict | None = None) -> dict:
    data = json.loads((GOLDEN / "worker_inspect.json").read_text())
    data["Config"]["Labels"] = labels
    if host_over:
        data["HostConfig"].update(host_over)
    return data


MANAGED = _inspect({"artex.managed_by": "artex-runner", "artex.component": "worker"})
MANAGED_PROXY = _inspect({"artex.managed_by": "artex-runner", "artex.component": "egress-proxy"})
# Our own infrastructure carries artex-v1.* labels, never the runner's managed-by label (R2).
INFRA = _inspect({"artex-v1.component": "audit-writer", "artex-v1.engagement": "demo"})
EXEC_OUTPUT = b"total 0\ndrwx------ worker /workspace\n"

NET_ID = "c" * 64
# A runner-created per-task net (deletable) and the compose-created shared egress net (never managed-by, not deletable).
TASK_NET = {"Id": NET_ID, "Name": "artex-demo-task-t1", "Labels": {"artex.managed_by": "artex-runner", "artex.task": "t1"}}
EGRESS_NET = {"Id": "d" * 64, "Name": "artex-demo-egress", "Labels": {"artex-v1.role": "egress-net", "artex-v1.engagement": "demo"}}


class FakeDaemon:
    """A stub dockerd on a unix socket. It records every request line, answers container/exec inspects from a script,
    returns 204 for a start/mutation, and performs the 101 upgrade + bidirectional stream for an exec start."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.requests: list[tuple[str, str]] = []
        self.stdin_seen = bytearray()
        self.container_json: tuple[int, dict] = (200, MANAGED)
        self.exec_json: tuple[int, dict] = (200, {"ContainerID": GOLDEN_ID})
        self.network_json: tuple[int, dict] = (200, TASK_NET)

    async def start(self) -> None:
        self.server = await asyncio.start_unix_server(self._handle, str(self.path))

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = await reader.readuntil(b"\r\n\r\n")
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            writer.close()
            return
        lines = head.decode("latin-1").split("\r\n")
        method, target, _ = lines[0].split(" ")
        headers = {k.lower(): v.strip() for k, _, v in (ln.partition(":") for ln in lines[1:]) if _}
        body = b""
        if (clen := int(headers.get("content-length", "0"))) > 0:
            body = await reader.readexactly(clen)
        self.requests.append((method, target))
        if "upgrade" in headers.get("connection", "").lower():
            await self._hijack(reader, writer)
            return
        status, obj = self._route(method, target, body)
        await self._respond(writer, status, obj)

    def _route(self, method: str, target: str, body: bytes) -> tuple[int, object]:
        path = target.partition("?")[0]
        if path == "/_ping":
            return 200, "OK"
        if path.startswith("/exec/") and path.endswith("/json"):
            return self.exec_json
        if path.startswith("/containers/") and path.endswith("/json"):
            return self.container_json
        if method == "GET" and path.startswith("/networks/") and not path.endswith("/connect"):
            return self.network_json
        return 204, None

    async def _respond(self, writer: asyncio.StreamWriter, status: int, obj: object) -> None:
        body = b"" if obj is None else (obj.encode() if isinstance(obj, str) else json.dumps(obj).encode())
        writer.write(
            f"HTTP/1.1 {status} x\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii") + body)
        await writer.drain()
        writer.close()

    async def _hijack(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(b"HTTP/1.1 101 UPGRADED\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
        writer.write(EXEC_OUTPUT)
        await writer.drain()
        try:
            self.stdin_seen += await asyncio.wait_for(reader.read(4096), 1.0)
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError):
            pass
        writer.close()


class DownClient:
    async def submit(self, draft):
        raise AuditUnavailable("audit writer is down")


class OkClient:
    def __init__(self) -> None:
        self.events: list = []

    async def submit(self, draft):
        self.events.append(draft)
        return Stamped({"seq": len(self.events)})


async def _call(sock: Path, raw: bytes, *, trailer: bytes = b"") -> bytes:
    reader, writer = await asyncio.open_unix_connection(str(sock))
    writer.write(raw)
    await writer.drain()
    if trailer:
        await asyncio.sleep(0.05)
        writer.write(trailer)
        await writer.drain()
    out = await asyncio.wait_for(reader.read(), 5)
    writer.close()
    return out


def _req(method: str, target: str, *, body: bytes = b"", upgrade: bool = False, chunked: bool = False) -> bytes:
    lines = [f"{method} {target} HTTP/1.1", "Host: docker"]
    if upgrade:
        lines += ["Connection: Upgrade", "Upgrade: tcp"]
    if chunked:
        lines.append("Transfer-Encoding: chunked")
    elif body or method in ("POST", "PUT"):
        lines.append(f"Content-Length: {len(body)}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body


def _status(response: bytes) -> int:
    return int(response.split(b"\r\n", 1)[0].split(b" ")[1])


class ResolverTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.dir = tempfile.TemporaryDirectory()
        self.daemon = FakeDaemon(Path(self.dir.name) / "docker.sock")
        await self.daemon.start()
        self.resolver = Resolver(self.daemon.path)

    async def asyncTearDown(self) -> None:
        self.daemon.server.close()
        self.dir.cleanup()

    async def test_owned_container_returns_the_immutable_id(self):
        cid = await self.resolver.owned_container("artex-worker-t1")
        self.assertEqual(cid, GOLDEN_ID)

    async def test_foreign_infra_label_is_never_owned(self):
        self.daemon.container_json = (200, INFRA)
        result = await self.resolver.owned_container("artex-audit-writer")
        self.assertIsInstance(result, Refuse)
        self.assertEqual((result.rule, result.status), ("owner.foreign", 403))

    async def test_absent_container_is_a_typed_404(self):
        self.daemon.container_json = (404, {"message": "no such container"})
        result = await self.resolver.owned_container("artex-worker-gone")
        self.assertIsInstance(result, Refuse)
        self.assertEqual((result.rule, result.status), ("target.absent", 404))

    async def test_inspect_facts_reads_an_honest_captured_inspect(self):
        facts = await self.resolver.inspect_facts(ContainerId(GOLDEN_ID))
        self.assertIsInstance(facts, Facts)
        self.assertIsNone(check_facts(facts, plan_for()))

    async def test_exec_target_resolves_through_the_container_label(self):
        self.assertEqual(await self.resolver.exec_container("deadbeef"), GOLDEN_ID)
        self.daemon.container_json = (200, INFRA)
        result = await self.resolver.exec_container("deadbeef")
        self.assertIsInstance(result, Refuse)
        self.assertEqual(result.rule, "owner.foreign")


class ServiceTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.dir = tempfile.TemporaryDirectory()
        root = Path(self.dir.name)
        self.daemon = FakeDaemon(root / "docker.sock")
        await self.daemon.start()
        self.listen = root / "filtered.sock"
        self.audit = OkClient()
        self.gaps: list[str] = []
        self.on_gap = self.gaps.append
        await self._serve(self.audit)

    async def _serve(self, client) -> None:
        deps = BrokerDeps(
            plan=plan_for(),
            resolver=Resolver(self.daemon.path),
            log=BrokerLog(client, self.on_gap),
            docker_socket=self.daemon.path,
        )
        self.server = await asyncio.start_unix_server(lambda r, w: serve_request(deps, r, w), str(self.listen))

    async def asyncTearDown(self) -> None:
        self.server.close()
        self.daemon.server.close()
        self.dir.cleanup()

    async def test_pass_relays_request_and_response(self):
        out = await _call(self.listen, _req("GET", "/_ping"))
        self.assertEqual(_status(out), 200)
        self.assertTrue(out.endswith(b"OK"))
        self.assertIn(("GET", "/_ping"), self.daemon.requests)

    async def test_read_allow_is_not_recorded(self):
        await _call(self.listen, _req("GET", "/_ping"))
        self.assertEqual(self.audit.events, [])

    async def test_redirect_rewrites_the_target_to_the_resolved_id(self):
        out = await _call(self.listen, _req("POST", "/containers/artex-worker-t1/start"))
        self.assertEqual(_status(out), 204)
        starts = [t for m, t in self.daemon.requests if m == "POST" and t.endswith("/start")]
        self.assertEqual(starts, [f"/containers/{GOLDEN_ID}/start"])
        self.assertNotIn("artex-worker-t1", "".join(starts))

    async def test_mutate_allow_records_one_broker_decision(self):
        await _call(self.listen, _req("POST", "/networks/create", body=golden("network_create.json")))
        self.assertEqual(len(self.audit.events), 1)
        draft = self.audit.events[0]
        self.assertEqual(draft.type, "broker.decision")
        self.assertEqual(draft.fields["verdict"], "allow")

    async def test_unknown_route_is_refused_without_touching_the_daemon(self):
        out = await _call(self.listen, _req("POST", "/containers/abc/pause"))
        self.assertEqual(_status(out), 403)
        self.assertEqual(self.daemon.requests, [])

    async def test_chunked_request_body_is_refused(self):
        out = await _call(self.listen, _req("POST", "/containers/create?name=artex-worker-t1", chunked=True))
        self.assertEqual(_status(out), 400)
        self.assertEqual(self.daemon.requests, [])

    async def test_disallowed_query_key_is_refused(self):
        out = await _call(self.listen, _req("GET", "/containers/json?all=true&signal=KILL"))
        self.assertEqual(_status(out), 403)
        self.assertEqual(self.daemon.requests, [])

    async def test_upgrade_on_a_non_stream_route_is_refused(self):
        out = await _call(self.listen, _req("GET", "/_ping", upgrade=True))
        self.assertEqual(_status(out), 403)

    async def test_hijack_upgrades_and_splices_both_directions(self):
        out = await _call(self.listen, _req("POST", "/exec/abc/start", body=b'{"Detach":false,"Tty":false}',
                                            upgrade=True), trailer=b"STDIN-MARKER")
        self.assertIn(b"101", out.split(b"\r\n", 1)[0])
        self.assertIn(EXEC_OUTPUT, out)
        self.assertIn(b"STDIN-MARKER", bytes(self.daemon.stdin_seen))

    async def test_start_refuses_a_container_that_fails_the_contract(self):
        self.daemon.container_json = (200, _inspect(
            {"artex.managed_by": "artex-runner"}, {"Privileged": True}))
        out = await _call(self.listen, _req("POST", "/containers/artex-worker-t1/start"))
        self.assertEqual(_status(out), 403)
        self.assertNotIn("POST", [m for m, t in self.daemon.requests if t.endswith("/start")])

    def _recorded(self, verdict: str, rule: str) -> bool:
        return any(d.fields["verdict"] == verdict and d.fields["rule"] == rule for d in self.audit.events)

    # --- S1: percent-encoded traversal cannot smuggle one route's path past another route's policy ---

    async def test_traversal_get_reaches_version_as_route_unknown(self):
        out = await _call(self.listen, _req("GET", "/networks/artex-demo-task-%2f..%2f..%2fversion"))
        self.assertEqual(_status(out), 403)
        self.assertEqual(self.daemon.requests, [])
        self.assertTrue(self._recorded("block", "route.unknown"))
        self.assertFalse(self._recorded("allow", "network.inspect"))

    async def test_traversal_get_leaks_no_foreign_container_inspect(self):
        self.daemon.container_json = (200, INFRA)
        out = await _call(self.listen, _req("GET", "/networks/x%2f..%2f..%2fcontainers%2fvictim-gate%2fjson"))
        self.assertEqual(_status(out), 403)
        self.assertTrue(self._recorded("block", "owner.foreign"))
        self.assertNotIn(b"audit-writer", out)  # the foreign inspect body was never relayed to the client

    async def test_traversal_delete_of_a_sibling_container_is_refused(self):
        self.daemon.container_json = (200, INFRA)
        out = await _call(self.listen, _req("DELETE", "/networks/x%2f..%2f..%2fcontainers%2fvictim-gate"))
        self.assertEqual(_status(out), 403)
        self.assertTrue(self._recorded("block", "owner.foreign"))
        self.assertNotIn("DELETE", [m for m, _ in self.daemon.requests])

    async def test_traversal_connect_to_bridge_is_refused(self):
        body = json.dumps({"Container": GOLDEN_ID}).encode()
        out = await _call(self.listen, _req("POST", "/networks/x%2f..%2f..%2fnetworks%2fbridge/connect", body=body))
        self.assertEqual(_status(out), 403)
        self.assertTrue(self._recorded("block", "network.connect"))
        self.assertNotIn("POST", [m for m, t in self.daemon.requests if t.endswith("/connect")])

    async def test_encoded_query_delimiter_in_path_is_ambiguous(self):
        out = await _call(self.listen, _req("GET", "/containers/foo%3fbar/json"))
        self.assertEqual(_status(out), 403)
        self.assertEqual(self.daemon.requests, [])
        self.assertTrue(self._recorded("block", "path.ambiguous"))

    # --- S2: bytes past the exec.start framing never ride the hijack unjudged ---

    async def test_pipelined_delete_after_exec_start_is_refused_and_never_forwarded(self):
        smuggled = _req("DELETE", "/containers/victim-gate?force=true")
        raw = _req("POST", "/exec/abc/start", body=b'{"Detach":false,"Tty":false}', upgrade=True) + smuggled
        out = await _call(self.listen, raw)
        self.assertEqual(_status(out), 400)
        self.assertTrue(self._recorded("block", "request.pipelined"))
        self.assertEqual(self.daemon.requests, [])

    # --- O1: network verbs authorize by ownership, not by name-in-plan ---

    async def test_delete_of_the_shared_egress_net_by_name_is_refused(self):
        self.daemon.network_json = (200, EGRESS_NET)
        out = await _call(self.listen, _req("DELETE", "/networks/artex-demo-egress"))
        self.assertEqual(_status(out), 403)
        self.assertTrue(self._recorded("block", "owner.foreign"))
        self.assertNotIn("DELETE", [m for m, _ in self.daemon.requests])

    async def test_delete_of_an_owned_task_net_redirects_to_the_immutable_id(self):
        self.daemon.network_json = (200, TASK_NET)
        out = await _call(self.listen, _req("DELETE", "/networks/artex-demo-task-t1"))
        self.assertEqual(_status(out), 204)
        self.assertEqual([t for m, t in self.daemon.requests if m == "DELETE"], [f"/networks/{NET_ID}"])

    async def test_inspect_of_the_shared_egress_net_stays_an_allowed_read(self):
        self.daemon.network_json = (200, EGRESS_NET)
        out = await _call(self.listen, _req("GET", "/networks/artex-demo-egress"))
        self.assertEqual(_status(out), 200)
        self.assertIn(("GET", "/networks/artex-demo-egress"), self.daemon.requests)

    async def test_connect_of_a_foreign_container_to_egress_is_refused(self):
        self.daemon.container_json = (200, INFRA)
        body = json.dumps({"Container": GOLDEN_ID}).encode()
        out = await _call(self.listen, _req("POST", "/networks/artex-demo-egress/connect", body=body))
        self.assertEqual(_status(out), 403)
        self.assertTrue(self._recorded("block", "owner.foreign"))
        self.assertNotIn("POST", [m for m, t in self.daemon.requests if t.endswith("/connect")])

    async def test_connect_of_an_owned_worker_to_egress_is_refused_as_not_a_proxy(self):
        self.daemon.container_json = (200, MANAGED)  # runner-owned, but component=worker
        body = json.dumps({"Container": GOLDEN_ID}).encode()
        out = await _call(self.listen, _req("POST", "/networks/artex-demo-egress/connect", body=body))
        self.assertEqual(_status(out), 403)
        self.assertTrue(self._recorded("block", "owner.component"))

    async def test_connect_of_the_owned_proxy_to_egress_passes(self):
        self.daemon.container_json = (200, MANAGED_PROXY)
        body = json.dumps({"Container": GOLDEN_ID}).encode()
        out = await _call(self.listen, _req("POST", "/networks/artex-demo-egress/connect", body=body))
        self.assertEqual(_status(out), 204)
        self.assertIn(("POST", "/networks/artex-demo-egress/connect"), self.daemon.requests)

    # --- Nit: exec.inspect is ownership-gated, as its contract always claimed ---

    async def test_exec_inspect_of_a_foreign_exec_is_refused(self):
        self.daemon.container_json = (200, INFRA)
        out = await _call(self.listen, _req("GET", "/exec/abc/json"))
        self.assertEqual(_status(out), 403)
        self.assertTrue(self._recorded("block", "owner.foreign"))

    async def test_exec_inspect_of_an_owned_exec_passes(self):
        out = await _call(self.listen, _req("GET", "/exec/abc/json"))
        self.assertEqual(_status(out), 200)


class PipelineGuardBufferAttr(unittest.IsolatedAsyncioTestCase):
    """S2: the pipelined-bytes guard depends on StreamReader._buffer. It must fail loud, never fail open, if that
    private attribute is ever renamed."""

    async def test_assert_passes_on_current_runtime(self):
        self.assertTrue(hasattr(asyncio.StreamReader(), service._BUFFER_ATTR))
        assert_stream_buffer_attr()  # no raise on the runtime the broker runs on

    async def test_assert_raises_if_buffer_attr_renamed(self):
        original = service._BUFFER_ATTR
        service._BUFFER_ATTR = "_buffer_renamed_away"
        try:
            with self.assertRaises(RuntimeError):
                assert_stream_buffer_attr()
        finally:
            service._BUFFER_ATTR = original

    async def test_pipelined_fails_loud_when_buffer_absent(self):
        class NoBuffer:  # a reader-like object with no _buffer: the guard must raise, not report "not pipelined"
            pass
        with self.assertRaises(AttributeError):
            service._pipelined(NoBuffer())


class AuditHaltTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.dir = tempfile.TemporaryDirectory()
        root = Path(self.dir.name)
        self.daemon = FakeDaemon(root / "docker.sock")
        await self.daemon.start()
        self.listen = root / "filtered.sock"
        self.gaps: list[str] = []
        self.deps = BrokerDeps(
            plan=plan_for(),
            resolver=Resolver(self.daemon.path),
            log=BrokerLog(DownClient(), self.gaps.append),
            docker_socket=self.daemon.path,
        )
        self.server = await asyncio.start_unix_server(
            lambda r, w: serve_request(self.deps, r, w), str(self.listen))

    async def asyncTearDown(self) -> None:
        self.server.close()
        self.daemon.server.close()
        self.dir.cleanup()

    async def test_audit_unavailable_replies_503_and_sends_nothing(self):
        out = await _call(self.listen, _req("POST", "/networks/create", body=golden("network_create.json")))
        self.assertEqual(_status(out), 503)
        self.assertEqual(self.daemon.requests, [])

    async def test_halt_fires_after_three_consecutive_failures(self):
        for _ in range(CONSECUTIVE_FAILURES_BEFORE_HALT):
            await _call(self.listen, _req("POST", "/networks/create", body=golden("network_create.json")))
        self.assertTrue(self.gaps, "on_gap should have fired after 3 consecutive audit failures")


if __name__ == "__main__":
    unittest.main()
