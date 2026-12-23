import asyncio
import contextlib
import io
import json
import ssl
import sys
import tempfile
import threading
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import IPv4Address as IP
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from audit.client import AuditUnavailable, EventClient  # noqa: E402
from audit.protocol import grants  # noqa: E402
from audit.writer import FsyncSink, SequencedWriter, WriterFailed  # noqa: E402
from stream.events import read_events  # noqa: E402
from compose import pki  # noqa: E402
from proxy import dns, flow, http1, tls  # noqa: E402
from proxy.decisions import DecisionLog  # noqa: E402
from proxy.gate import PlanError, load_plan, parse_netlog_line  # noqa: E402
from scope.compile import compile_plan  # noqa: E402
from scope.model import ClientKind, Hostname, parse_source  # noqa: E402
from scope.never import NEVER_NETS  # noqa: E402
from tests.support import GOLDEN, PINS, concrete_manifest, example_plan  # noqa: E402

LOCAL = IP("127.0.0.1")
APP = Hostname("app.acme.test")


class RecordingClient:
    """Stands in for EventClient: records drafts, can be told to fail."""

    def __init__(self):
        self.drafts, self.fail = [], False

    async def submit(self, draft):
        if self.fail:
            raise AuditUnavailable("forced")
        self.drafts.append(draft.fields)
        return type("S", (), {"seq": len(self.drafts)})()

    def verdicts(self):
        return [(d["verdict"], d["rule"]) for d in self.drafts]


class Upstream:
    """A real HTTP server that records everything that reaches it."""

    def __init__(self, ssl_context=None):
        hits = self.hits = []

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _serve(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                if self.headers.get("Transfer-Encoding") == "chunked":
                    body = b""
                    while (n := int(self.rfile.readline().strip() or b"0", 16)):
                        body += self.rfile.read(n)
                        self.rfile.readline()
                    self.rfile.readline()
                hits.append((self.command, self.path, dict(self.headers), body))
                out = f"ok:{self.path}".encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            do_GET = do_POST = do_DELETE = do_PUT = _serve

            def log_message(self, *a):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        if ssl_context:
            self.server.socket = ssl_context.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def plan_for(app_port: int):
    """The example engagement with app.acme.test pinned to loopback at the upstream's port."""
    pins = {**PINS, APP: frozenset({LOCAL}), Hostname("crt.sh"): frozenset({IP("127.0.0.2")})}
    return compile_plan(concrete_manifest(scope__app__0__host=f"app.acme.test:{app_port}"), pins, never=())


async def raw(port: int, data: bytes, *, tls_ctx=None, server_hostname=None, timeout=5.0) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", port, ssl=tls_ctx, server_hostname=server_hostname)
    writer.write(data)
    await writer.drain()
    try:
        return await asyncio.wait_for(reader.read(), timeout)
    except ConnectionResetError:
        return b""
    finally:
        writer.close()


def get(path, host="app.acme.test", method="GET", extra=""):
    return f"{method} {path} HTTP/1.1\r\nHost: {host}\r\n{extra}\r\n".encode()


class ProxyCase(unittest.IsolatedAsyncioTestCase):
    def prepare(self):
        """(leaf contexts for the proxy, TLS context for the upstream server or None, upstream client context)"""
        return {}, None, tls.upstream_context()

    async def asyncSetUp(self):
        leaves, upstream_server_ctx, upstream_client_ctx = self.prepare()
        self.up = Upstream(upstream_server_ctx)
        self.plan = plan_for(self.up.port)
        self.client = RecordingClient()
        self.gaps = []
        log = DecisionLog(self.client, self.gaps.append)
        self.deps = flow.FlowDeps(
            self.plan, log, lambda sock: (LOCAL, self.up.port), flow.make_connect(upstream_client_ctx, mark=False), leaves
        )
        self.acceptor = await flow.serve(self.deps, "127.0.0.1", 0)

    async def asyncTearDown(self):
        self.acceptor.close()
        self.up.close()

    async def send(self, data: bytes, **kw) -> bytes:
        return await raw(self.acceptor.port, data, **kw)


class HttpRelay(ProxyCase):
    async def test_allowed_request_is_relayed_after_its_decision_is_recorded(self):
        out = await self.send(get("/api/users/9"))
        self.assertTrue(out.startswith(b"HTTP/1.1 200"))
        self.assertTrue(out.endswith(b"ok:/api/users/9"))
        self.assertEqual(self.client.verdicts(), [("allow", "/scope/app/0")])
        self.assertEqual(len(self.up.hits), 1)
        self.assertEqual(self.up.hits[0][2]["Connection"], "close")

    async def test_a_local_listener_stamps_local_and_a_peer_attributed_one_stamps_the_peer(self):
        await self.send(get("/api/users/9"))
        attributed = await flow.serve(self.deps, "127.0.0.1", 0, attribute_peer=True)
        try:
            await raw(attributed.port, get("/api/users/9"))
        finally:
            attributed.close()
        self.assertEqual([d["source"] for d in self.client.drafts], ["local", "127.0.0.1"])

    async def test_blocked_requests_never_reach_the_upstream(self):
        rows = [
            ("method deny", get("/api/x", method="DELETE"), "/scope/app/0/method_deny/0"),
            ("path deny", get("/admin/users"), "/scope/app/0/path_deny/0"),
            ("encoded dotdot", get("/%2e%2e/admin/x"), "/scope/app/0/path_deny/0"),
            ("double encoded", get("/%252e%252e/admin"), "/scope/app/0/path_deny/0"),
            ("backslash", get("/x\\..\\admin"), "/scope/app/0/path_deny/0"),
            ("semicolon", get("/admin;x=1/y"), "/scope/app/0/path_deny/0"),
            ("overlong utf8", get("/%c0%ae%c0%ae/admin"), "builtin:path_ambiguous"),
            ("fragment hides a dotdot", get("/x#/../admin/y"), "builtin:path_ambiguous"),
            ("legacy %u escape", get("/%u0061dmin/x"), "builtin:path_ambiguous"),
            ("method override query _method", get("/api/users/9?_method=DELETE", method="POST"), "/scope/app/0/method_deny/0"),
            ("method override query _http_method", get("/api/users/9?a=1&_HTTP_METHOD=delete", method="POST"), "/scope/app/0/method_deny/0"),
            ("method override query semicolon and encoded", get("/api/users/9?a=1;%5fmethod=%44ELETE", method="POST"), "/scope/app/0/method_deny/0"),
            ("method override header", get("/x", method="POST", extra="X-HTTP-Method-Override: DELETE\r\n"),
             "/scope/app/0/method_deny/0"),
            ("denied host header", get("/", host="admin.acme.test"), "/scope/network/deny/0"),
            ("unknown host header", get("/", host="evil.test"), "builtin:host_not_governed"),
            ("host port mismatch", get("/", host="app.acme.test:1"), "builtin:host_not_governed"),
        ]
        for label, data, rule in rows:
            with self.subTest(label):
                before = len(self.client.drafts)
                out = await self.send(data)
                self.assertTrue(out.startswith(b"HTTP/1.1 403"), out)
                self.assertEqual(self.client.verdicts()[before:], [("block", rule)])
        self.assertEqual(self.up.hits, [])

    async def test_malformed_and_ambiguous_heads_are_refused_and_logged(self):
        body = b"x" * 5
        rows = {
            "content-length and transfer-encoding": get("/", method="POST", extra="Content-Length: 5\r\nTransfer-Encoding: chunked\r\n") + body,
            "duplicate content-length": get("/", method="POST", extra="Content-Length: 5\r\nContent-Length: 5\r\n") + body,
            "duplicate host": b"GET / HTTP/1.1\r\nHost: app.acme.test\r\nHost: evil.test\r\n\r\n",
            "no host": b"GET / HTTP/1.1\r\n\r\n",
            "obs-fold": b"GET / HTTP/1.1\r\nHost: app.acme.test\r\n X: y\r\n\r\n",
            "bare LF": b"GET / HTTP/1.1\nHost: app.acme.test\n\n",
            "connect": b"CONNECT app.acme.test:443 HTTP/1.1\r\nHost: app.acme.test\r\n\r\n",
            "upgrade": get("/", extra="Upgrade: websocket\r\nConnection: Upgrade\r\n"),
            "absolute form for another host": b"GET http://evil.test/admin HTTP/1.1\r\nHost: app.acme.test\r\n\r\n",
            "http 1.0": b"GET / HTTP/1.0\r\nHost: app.acme.test\r\n\r\n",
            "space in target": b"GET /a b HTTP/1.1\r\nHost: app.acme.test\r\n\r\n",
            "raw non-ascii target": b"GET /\xc0\xaf HTTP/1.1\r\nHost: app.acme.test\r\n\r\n",
            "bad transfer-encoding": get("/", method="POST", extra="Transfer-Encoding: gzip, chunked\r\n"),
        }
        for label, data in rows.items():
            with self.subTest(label):
                before = len(self.client.drafts)
                out = await self.send(data)
                self.assertTrue(out.startswith(b"HTTP/1.1 400"), out)
                self.assertEqual(self.client.verdicts()[before:], [("block", "builtin:http_malformed")])
        self.assertEqual(self.up.hits, [])

    async def test_a_pipelined_second_request_never_reaches_the_upstream(self):
        first = get("/api/ok", method="POST", extra="Content-Length: 3\r\n") + b"abc"
        out = await self.send(first + get("/admin/secret"))
        self.assertEqual(out.count(b"HTTP/1.1 200"), 1)
        self.assertEqual([h[1] for h in self.up.hits], ["/api/ok"])
        self.assertEqual(len(self.client.drafts), 1)

    async def test_request_bodies_are_forwarded_exactly(self):
        await self.send(get("/api/up", method="POST", extra="Content-Length: 11\r\n") + b"hello world")
        chunked = get("/api/up2", method="PUT", extra="Transfer-Encoding: chunked\r\n") + b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
        await self.send(chunked)
        self.assertEqual([h[3] for h in self.up.hits], [b"hello world", b"hello world"])

    async def test_the_upstream_receives_the_path_that_was_judged(self):
        rows = [
            ("/admin/..;/x", "/x"),
            ("/admin/..\\x", "/x"),
            ("/admin/..%5cx", "/x"),
            ("/admin/%2e%2e;/x", "/x"),
            ("/Api/Users%2f9?Id=1&q=%2e%2e", "/Api/Users/9?Id=1&q=%2e%2e"),
        ]
        for target, sent in rows:
            with self.subTest(target):
                self.up.hits.clear()
                out = await self.send(get(target))
                self.assertTrue(out.startswith(b"HTTP/1.1 200"), out)
                self.assertEqual([h[1] for h in self.up.hits], [sent])

    async def test_absolute_form_matching_host_is_relayed_as_origin_form(self):
        out = await self.send(f"GET http://app.acme.test:{self.up.port}/api/z?q=1 HTTP/1.1\r\nHost: app.acme.test:{self.up.port}\r\n\r\n".encode())
        self.assertTrue(out.endswith(b"ok:/api/z?q=1"))

    async def test_when_audit_is_unavailable_the_request_is_refused_and_nothing_is_forwarded(self):
        self.client.fail = True
        out = await self.send(get("/api/users"))
        self.assertTrue(out.startswith(b"HTTP/1.1 503"))
        self.assertEqual(self.up.hits, [])
        self.assertEqual(self.gaps, [])

    async def test_an_allowed_request_to_a_dead_upstream_is_a_502_not_a_hang(self):
        self.up.server.shutdown()
        self.up.server.server_close()
        out = await self.send(get("/api/users"))
        self.assertTrue(out.startswith(b"HTTP/1.1 502"), out)
        self.assertEqual(self.client.verdicts(), [("allow", "/scope/app/0")])

    async def test_sustained_audit_failure_halts_the_gate(self):
        self.client.fail = True
        for _ in range(3):
            await self.send(get("/api/users"))
        self.assertEqual(len(self.gaps), 1)

    async def test_live_decision_equals_the_pure_plan_for_every_row(self):
        rows = [("GET", "/a"), ("DELETE", "/a"), ("GET", "/admin"), ("GET", "/%2e%2e/admin"), ("GET", "/a%00"), ("PUT", "/ok;x/../ok")]
        for method, target in rows:
            with self.subTest((method, target)):
                self.client.drafts.clear()
                await self.send(get(target, method=method))
                direct = self.plan.request_verdict(APP, self.up.port, method, target, dst_ip=LOCAL)
                self.assertEqual(self.client.drafts, [direct.fields()])


class RawUpstream:
    """Records the exact bytes of every connection."""

    async def start(self):
        self.caps = []

        async def handle(r, w):
            data = b""
            try:
                while chunk := await asyncio.wait_for(r.read(65536), 0.5):
                    data += chunk
            except asyncio.TimeoutError:
                pass
            self.caps.append(data)
            w.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            await w.drain()
            w.close()

        self.server = await asyncio.start_server(handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]


class ChunkedTrailers(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.up = RawUpstream()
        await self.up.start()
        self.client = RecordingClient()
        deps = flow.FlowDeps(plan_for(self.up.port), DecisionLog(self.client, lambda w: None),
                             lambda s: (LOCAL, self.up.port), flow.make_connect(tls.upstream_context(), mark=False), {})
        self.acceptor = await flow.serve(deps, "127.0.0.1", 0)
        self.addAsyncCleanup(self.close)

    async def close(self):
        self.acceptor.close()
        self.up.server.close()

    SECOND = b"GET /admin/pwn HTTP/1.1\r\nHost: app.acme.test\r\n\r\n"

    async def post(self, tail: bytes) -> bytes:
        head = get("/api/ok", method="POST", extra="Transfer-Encoding: chunked\r\n")
        out = await raw(self.acceptor.port, head + b"5\r\nhello\r\n" + tail)
        await asyncio.sleep(0.7)
        return out

    async def test_trailers_are_read_and_never_forwarded(self):
        await self.post(b"0\r\nX-Sum: 1\r\nX-Other: 2\r\n\r\n" + self.SECOND)
        self.assertEqual(len(self.up.caps), 1)
        self.assertTrue(self.up.caps[0].endswith(b"5\r\nhello\r\n0\r\n\r\n"), self.up.caps[0])
        self.assertNotIn(b"X-Sum", self.up.caps[0])
        self.assertNotIn(b"/admin/pwn", self.up.caps[0])
        self.assertEqual(len(self.client.drafts), 1)

    async def test_a_trailer_that_is_not_a_header_line_is_refused_and_smuggles_nothing(self):
        rows = {
            "bare LF then a request": b"0\r\nX-T: 1\nGET /admin/pwn HTTP/1.1\nHost: app.acme.test\n\r\n",
            "request line as a trailer": b"0\r\nGET /admin/pwn HTTP/1.1\r\n\r\n",
            "control character": b"0\r\nX-T: a\x01b\r\n\r\n",
            "too many": b"0\r\n" + b"X-T: 1\r\n" * 40 + b"\r\n",
        }
        for label, tail in rows.items():
            with self.subTest(label):
                self.up.caps.clear()
                await self.post(tail + self.SECOND)
                self.assertEqual(len(self.up.caps), 1)
                self.assertNotIn(b"/admin/pwn", self.up.caps[0])
                self.assertFalse(self.up.caps[0].endswith(b"0\r\n\r\n"), self.up.caps[0])


class WithTheRealWriter(unittest.IsolatedAsyncioTestCase):
    """The proxy's log is the audit writer: decisions land in the stream with a seq before the upstream is touched."""

    async def start(self, sink_cls):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        tmp = Path(self.tmp.name)
        self.grants = grants(tmp / "sock")
        self.writer = SequencedWriter("acme-2026-12", sink_cls(tmp / "stream.jsonl"), self.grants, example_plan().manifest_digest)
        self.task = asyncio.create_task(self.writer.serve())
        self.addAsyncCleanup(self.stop)
        while not all(g.socket.exists() for g in self.grants):
            await asyncio.sleep(0.01)
        by = {g.name: EventClient(g.socket, timeout_s=10) for g in self.grants}
        self.up = Upstream()
        self.addCleanup(self.up.close)
        self.gaps = []
        plan = plan_for(self.up.port)
        deps = flow.FlowDeps(plan, DecisionLog(by["proxy"], self.gaps.append), lambda s: (LOCAL, self.up.port),
                             flow.make_connect(tls.upstream_context(), mark=False), {})
        self.acceptor = await flow.serve(deps, "127.0.0.1", 0)
        self.addCleanup(self.acceptor.close)
        return by["supervisor"], tmp / "stream.jsonl"

    async def stop(self):
        self.task.cancel()
        try:
            await self.task
        except (asyncio.CancelledError, WriterFailed):
            pass

    async def test_decisions_are_durable_events_with_increasing_seq(self):
        supervisor, path = await self.start(FsyncSink)
        await supervisor.open_run(example_plan().manifest_digest, "sha256:" + "ab" * 32)
        await raw(self.acceptor.port, get("/api/a"))
        await raw(self.acceptor.port, get("/admin/b"))
        events = read_events(path)
        self.assertEqual([e["seq"] for e in events], [1, 2, 3])
        self.assertEqual([e["verdict"] for e in events[1:]], ["allow", "block"])
        self.assertEqual([h[1] for h in self.up.hits], ["/api/a"])

    async def test_no_open_run_means_the_request_is_refused(self):
        await self.start(FsyncSink)
        out = await raw(self.acceptor.port, get("/api/a"))
        self.assertTrue(out.startswith(b"HTTP/1.1 503"))
        self.assertEqual(self.up.hits, [])

    async def test_a_failed_audit_write_makes_the_gate_refuse(self):
        class FailAfterStart(FsyncSink):
            def write(self, text):
                if '"scope.decision"' in text:
                    raise OSError("disk full")
                return super().write(text)

        supervisor, _ = await self.start(FailAfterStart)
        await supervisor.open_run(example_plan().manifest_digest, "sha256:" + "ab" * 32)
        for _ in range(2):
            out = await raw(self.acceptor.port, get("/api/a"))
            self.assertTrue(out.startswith(b"HTTP/1.1 503"), out)
        self.assertEqual(self.up.hits, [])


class TlsLeg(ProxyCase):
    """Real TLS end to end on loopback: engagement CA, minted leaf, terminating proxy, TLS upstream."""

    def prepare(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        tmp = Path(self.tmp.name)
        end = datetime.now(timezone.utc) + timedelta(days=1)
        ca = pki.ensure_ca(tmp / "ca", [APP], end)
        crt, key = pki.mint_leaf(ca, APP, tmp / "leaf", end)
        self.trusting = ssl.create_default_context(cafile=str(ca.cert))
        upstream_server = tls.server_context(crt, key)
        return {APP: tls.server_context(crt, key)}, upstream_server, tls.upstream_context(ca.cert)

    async def settle(self, n=1):
        for _ in range(100):
            if len(self.client.drafts) >= n:
                return
            await asyncio.sleep(0.02)

    async def test_trusting_client_is_terminated_decided_and_relayed_over_tls(self):
        out = await self.send(get("/api/x"), tls_ctx=self.trusting, server_hostname="app.acme.test")
        self.assertTrue(out.endswith(b"ok:/api/x"), out)
        self.assertEqual(self.client.verdicts(), [("allow", "/scope/app/0")])
        self.assertEqual(len(self.up.hits), 1)

    async def test_path_and_method_scope_apply_inside_tls(self):
        for data in (get("/admin/x"), get("/x", method="DELETE")):
            out = await self.send(data, tls_ctx=self.trusting, server_hostname="app.acme.test")
            self.assertTrue(out.startswith(b"HTTP/1.1 403"))
        self.assertEqual(self.up.hits, [])

    async def test_a_client_that_does_not_trust_the_ca_leaves_a_logged_block(self):
        with self.assertRaises((ssl.SSLError, ConnectionError)):
            await self.send(get("/"), tls_ctx=ssl.create_default_context(), server_hostname="app.acme.test")
        await self.settle()
        self.assertEqual(self.client.drafts[0]["rule"], "app:tls_intercept_failed")
        self.assertEqual((self.client.drafts[0]["verdict"], self.client.drafts[0]["layer"]), ("block", "app"))
        self.assertEqual(self.up.hits, [])

    async def test_host_header_that_differs_from_sni_is_refused(self):
        out = await self.send(get("/", host="admin.acme.test"), tls_ctx=self.trusting, server_hostname="app.acme.test")
        self.assertTrue(out.startswith(b"HTTP/1.1 403"))
        self.assertEqual(self.client.verdicts(), [("block", "builtin:host_sni_mismatch")])

    async def test_unknown_or_missing_sni_on_the_governed_address_is_refused(self):
        permissive = ssl.create_default_context()
        permissive.check_hostname, permissive.verify_mode = False, ssl.CERT_NONE
        for name, rule in (("other.example", "builtin:host_not_governed"), (None, "builtin:no_sni")):
            with self.subTest(name):
                self.client.drafts.clear()
                with self.assertRaises((ssl.SSLError, ConnectionError)):
                    await self.send(get("/"), tls_ctx=permissive, server_hostname=name)
                await self.settle()
                self.assertEqual(self.client.drafts[0]["rule"], rule)


class FlowVerdicts(ProxyCase):
    async def test_ungoverned_allowed_flow_is_spliced_byte_for_byte(self):
        echo = await asyncio.start_server(lambda r, w: self._echo(r, w), "127.0.0.2", 0)
        port = echo.sockets[0].getsockname()[1]
        self.deps.original_dst = lambda sock: (IP("127.0.0.2"), port)
        out = await self.send(b"\x00\x01binary-not-http")
        self.assertEqual(out, b"\x00\x01binary-not-http")
        self.assertEqual(self.client.verdicts(), [("allow", "/scope/osint_sources/cert-transparency/0")])
        echo.close()

    @staticmethod
    async def _echo(reader, writer):
        writer.write(await reader.read(100))
        await writer.drain()
        writer.close()

    async def test_flow_to_a_disallowed_address_is_refused(self):
        self.deps.original_dst = lambda sock: (IP("198.51.100.7"), 443)
        out = await self.send(get("/"))
        self.assertEqual(out, b"")
        self.assertEqual(self.client.verdicts(), [("block", "builtin:default_drop")])

    async def test_a_flow_to_the_never_list_is_refused_and_logged_even_when_the_plan_would_splice_it(self):
        self.deps.plan = replace(self.plan, nets=replace(self.plan.nets, never=NEVER_NETS))
        for ip in ("127.0.0.1", "169.254.169.254", "224.0.0.1", "0.0.0.0"):
            with self.subTest(ip):
                self.client.drafts.clear()
                self.deps.original_dst = lambda sock, ip=ip: (IP(ip), self.up.port)
                self.assertEqual(await self.send(get("/")), b"")
                self.assertEqual(self.client.verdicts(), [("block", "builtin:never_list")])
        self.assertEqual(self.up.hits, [])

    async def test_the_dialer_itself_refuses_the_never_list(self):
        connect = flow.make_connect(tls.upstream_context(), NEVER_NETS, mark=False)
        for ip in ("127.0.0.1", "169.254.169.254"):
            with self.assertRaises(OSError):
                await connect(IP(ip), self.up.port, None, False)
        reader, writer = await flow.make_connect(tls.upstream_context(), (), mark=False)(IP("127.0.0.1"), self.up.port, None, False)
        writer.close()

    async def test_garbage_on_a_governed_port_is_refused(self):
        out = await self.send(b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c")
        self.assertEqual(out, b"")
        self.assertEqual(self.client.verdicts(), [("block", "builtin:unparseable")])

    async def test_a_lowercase_method_is_not_http_and_is_refused_at_the_flow(self):
        out = await self.send(get("/api/x", method="delete"))
        self.assertEqual(out, b"")
        self.assertEqual(self.client.verdicts(), [("block", "builtin:unparseable")])

    async def test_flow_refused_when_audit_is_down(self):
        self.client.fail = True
        self.deps.original_dst = lambda sock: (IP("198.51.100.7"), 443)
        self.assertEqual(await self.send(get("/")), b"")


class Classify(unittest.TestCase):
    @staticmethod
    def hello(name):
        ctx = ssl.create_default_context()
        inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
        obj = ctx.wrap_bio(inc, out, server_hostname=name)
        try:
            obj.do_handshake()
        except ssl.SSLWantReadError:
            pass
        return out.read()

    def test_sni_is_read_from_a_real_client_hello(self):
        self.assertEqual(tls.classify(self.hello("app.acme.test")), (ClientKind.TLS, "app.acme.test"))
        self.assertEqual(tls.classify(self.hello("Crt.SH")), (ClientKind.TLS, "crt.sh"))

    def test_partial_hello_needs_more_bytes_and_truncation_never_raises(self):
        data = self.hello("app.acme.test")
        for cut in (1, 4, 5, 30, len(data) - 1):
            self.assertIsNone(tls.classify(data[:cut]))

    def test_non_tls_classification(self):
        self.assertEqual(tls.classify(b"GET / HTTP/1.1\r\n")[0], ClientKind.HTTP)
        self.assertIsNone(tls.classify(b"GE"))
        self.assertEqual(tls.classify(b"\x00\x01\x02")[0], ClientKind.GARBAGE)
        self.assertEqual(tls.classify(b"\x16\x03\x01\x00\x05\x02\x00\x00\x01\x00")[0], ClientKind.GARBAGE)


class ParseHead(unittest.TestCase):
    def test_a_clean_head_parses(self):
        h = http1.parse_head(b"GET /a%2fb?q=1 HTTP/1.1\r\nHost: App.Acme.Test:443\r\nX-Http-Method-Override: delete, put\r\n\r\n")
        self.assertEqual((h.method, h.path, h.host, h.host_port), ("GET", "/a%2fb?q=1", APP, 443))
        self.assertEqual(h.override_methods, ("delete", "put"))

    def test_query_method_overrides_join_the_header_ones(self):
        h = http1.parse_head(b"POST /a?x=1&_method=Patch&_http_method=put,delete&other=2 HTTP/1.1\r\nHost: a.test\r\nX-Method-Override: trace\r\n\r\n")
        self.assertEqual(h.override_methods, ("trace", "Patch", "put", "delete"))

    def test_serialized_head_forces_connection_close_and_drops_hop_headers(self):
        h = http1.parse_head(b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: keep-alive\r\nKeep-Alive: 5\r\nX-A: 1\r\n\r\n")
        wire = http1.serialize_head(h)
        self.assertEqual(wire, b"GET / HTTP/1.1\r\nHost: a.test\r\nX-A: 1\r\nConnection: close\r\n\r\n")


class Dns(unittest.IsolatedAsyncioTestCase):
    @staticmethod
    def query(name, qtype=1):
        q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
        return b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + q + qtype.to_bytes(2, "big") + b"\x00\x01"

    async def ask(self, name, qtype=1, fail=False):
        client = RecordingClient()
        client.fail = fail
        resp = await dns.answer(example_plan(), DecisionLog(client, lambda _: None), self.query(name, qtype))
        return resp, client

    async def test_pinned_name_gets_its_pinned_address_and_is_logged(self):
        resp, client = await self.ask("app.acme.test")
        self.assertEqual(resp[3] & 0x0F, 0)
        self.assertEqual(resp[-4:], bytes([203, 0, 113, 10]))
        self.assertEqual(client.verdicts(), [("allow", "/scope/network/allow/1")])

    async def test_unpinned_denied_and_aaaa(self):
        for name, rule in [("evil.test", "builtin:dns_unpinned"), ("admin.acme.test", "/scope/network/deny/0")]:
            resp, client = await self.ask(name)
            self.assertEqual(resp[3] & 0x0F, 3)
            self.assertEqual(client.verdicts(), [("block", rule)])
        resp, _ = await self.ask("app.acme.test", qtype=28)
        self.assertEqual((resp[3] & 0x0F, resp[6:8]), (0, b"\x00\x00"))

    async def test_a_peer_attributed_listener_names_the_asking_proxy_over_udp_and_tcp(self):
        client = RecordingClient()
        log = DecisionLog(client, lambda _: None)
        for attribute_peer, want in ((False, "local"), (True, "127.0.0.1")):
            client.drafts.clear()
            udp, tcp = await dns.serve(example_plan(), log, "127.0.0.1", 0, attribute_peer=attribute_peer)
            loop = asyncio.get_running_loop()
            fut = loop.create_future()

            class P(asyncio.DatagramProtocol):
                def datagram_received(self, data, addr):
                    fut.set_result(data)

            t, _ = await loop.create_datagram_endpoint(P, remote_addr=("127.0.0.1", udp.get_extra_info("sockname")[1]))
            t.sendto(self.query("app.acme.test"))
            await asyncio.wait_for(fut, 5)
            reader, writer = await asyncio.open_connection("127.0.0.1", tcp.sockets[0].getsockname()[1])
            wire = self.query("app.acme.test")
            writer.write(len(wire).to_bytes(2, "big") + wire)
            await asyncio.wait_for(reader.read(), 5)
            writer.close()
            t.close(); udp.close(); tcp.close()
            self.assertEqual([d["source"] for d in client.drafts], [want, want])

    async def test_servfail_when_audit_is_down_and_garbage_is_dropped(self):
        resp, _ = await self.ask("app.acme.test", fail=True)
        self.assertEqual(resp[3] & 0x0F, 2)
        self.assertIsNone(await dns.answer(example_plan(), DecisionLog(RecordingClient(), lambda _: None), b"\x00"))

    async def test_udp_end_to_end(self):
        udp, tcp = await dns.serve(example_plan(), DecisionLog(RecordingClient(), lambda _: None), "127.0.0.1", 0)
        port = udp.get_extra_info("sockname")[1]
        loop = asyncio.get_running_loop()
        fut = loop.create_future()

        class P(asyncio.DatagramProtocol):
            def datagram_received(self, data, addr):
                fut.set_result(data)

        t, _ = await loop.create_datagram_endpoint(P, remote_addr=("127.0.0.1", port))
        t.sendto(self.query("app.acme.test"))
        self.assertEqual((await asyncio.wait_for(fut, 5))[-4:], bytes([203, 0, 113, 10]))
        t.close(); udp.close(); tcp.close()


class AttributedLogs(unittest.IsolatedAsyncioTestCase):
    async def test_three_failures_across_different_sources_halt_the_gate_once(self):
        client, halts = RecordingClient(), []
        client.fail = True
        log = DecisionLog(client, halts.append)
        decision = example_plan().dns_verdict(Hostname("app.acme.test"))
        for source in ("10.201.5.7", "10.201.5.8", "local"):
            with self.assertRaises(AuditUnavailable):
                await log.for_source(parse_source(source)).record(decision)
        self.assertEqual(len(halts), 1)


class GateBits(unittest.TestCase):
    def test_netlog_line_becomes_a_network_decision(self):
        line = json.dumps({"oob.prefix": "S:block:builtin:default_drop", "ip.daddr": "198.51.100.7", "tcp.dport": 443, "ip.protocol": 6})
        d = parse_netlog_line(line)
        self.assertEqual(d.fields(), {"destination": "198.51.100.7:443/tcp", "target": "third_party", "layer": "network",
                                      "verdict": "block", "rule": "builtin:default_drop", "source": "local"})
        allow = parse_netlog_line(json.dumps({"oob.prefix": "S:allow:/scope/network/allow/0", "ip.daddr": "203.0.113.9", "udp.dport": 53, "ip.protocol": 17}))
        self.assertEqual((allow.verdict.value, allow.target.value, allow.destination), ("allow", "target", "203.0.113.9:53/udp"))
        for junk in ("", "not json", '{"oob.prefix": "X:allow:r"}', '{"oob.prefix": "S:maybe:r", "ip.daddr": "1.1.1.1"}'):
            self.assertIsNone(parse_netlog_line(junk))

    def test_a_forwarded_packet_is_attributed_to_its_source_and_a_local_one_is_not(self):
        rec = {"ip.daddr": "198.51.100.7", "tcp.dport": 443, "ip.protocol": 6, "src_ip": "10.201.5.7"}
        forwarded = parse_netlog_line(json.dumps({**rec, "oob.prefix": "F:block:builtin:default_drop"}))
        local = parse_netlog_line(json.dumps({**rec, "oob.prefix": "S:block:builtin:default_drop"}))
        self.assertEqual((forwarded.source, local.source), ("10.201.5.7", "local"))
        for bad in ({"src_ip": "not-an-ip"}, {"src_ip": None}):
            self.assertIsNone(parse_netlog_line(json.dumps({**rec, **bad, "oob.prefix": "F:block:builtin:default_drop"})))
        no_source = {k: v for k, v in rec.items() if k != "src_ip"}
        self.assertIsNone(parse_netlog_line(json.dumps({**no_source, "oob.prefix": "F:block:builtin:default_drop"})))

    def test_real_ulogd_records_become_network_decisions(self):
        """Records captured from ulogd 2.0.8 in the gate image, one per protocol and rule."""
        lines = (GOLDEN / "ulogd-2.0.8-records.jsonl").read_text().splitlines()
        got = [(d.destination, d.rule.render()) for d in map(parse_netlog_line, lines)]
        self.assertEqual(got, [
            ("198.51.100.7:80/tcp", "builtin:default_drop"), ("198.51.100.10:9999/udp", "builtin:udp_drop"),
            ("198.51.100.7/icmp", "builtin:default_drop"), ("169.254.169.254:80/tcp", "builtin:never_list"),
            ("198.51.100.10:8080/tcp", "/scope/app/0"),
        ])
        allow = parse_netlog_line(lines[-1])
        self.assertEqual((allow.verdict.value, allow.target.value, allow.layer.value), ("allow", "target", "network"))

    def test_a_renamed_ulogd_field_halts_the_gate_instead_of_dropping_decisions(self):
        from proxy.gate import tail
        renamed = json.loads((GOLDEN / "ulogd-2.0.8-records.jsonl").read_text().splitlines()[0])
        renamed["destination_ip"] = renamed.pop("dest_ip")

        async def scenario():
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "netlog.jsonl"
                path.write_text("")
                halts: list[str] = []
                client = RecordingClient()
                task = asyncio.ensure_future(tail(path, DecisionLog(client, halts.append), halts.append, max_unparsed=3))
                await asyncio.sleep(0.1)
                with open(path, "a") as fh:
                    fh.write((GOLDEN / "ulogd-2.0.8-records.jsonl").read_text().splitlines()[0] + "\n")
                    for _ in range(2):
                        fh.write(json.dumps(renamed) + "\n")
                    fh.flush()
                    await asyncio.sleep(0.3)
                    self.assertEqual(halts, [])
                    fh.write(json.dumps(renamed) + "\n")
                    fh.flush()
                    await asyncio.sleep(0.3)
                task.cancel()
                return halts, client.drafts

        with contextlib.redirect_stderr(io.StringIO()) as err:
            halts, drafts = asyncio.run(scenario())
        self.assertEqual(err.getvalue().count("unreadable ulogd record"), 3)
        self.assertEqual(len(halts), 1)
        self.assertIn("3 ulogd records", halts[0])
        self.assertEqual([d["rule"] for d in drafts], ["builtin:default_drop"])

    def test_netlog_accepts_integer_addresses_and_string_forms(self):
        for key, value in (("ip.daddr", 3325256711), ("ip.daddr.str", "198.51.100.7")):
            d = parse_netlog_line(json.dumps({"oob.prefix": "S:block:builtin:default_drop", key: value, "tcp.dport": 22, "ip.protocol": 6}))
            self.assertEqual(d.destination, "198.51.100.7:22/tcp")

    def test_ulogd_config_points_at_the_plugins_the_image_installed(self):
        from compose.spec import render_ulogd_conf
        from proxy.gate import ULOGD_PLUGINS, ulogd_config
        with tempfile.TemporaryDirectory() as tmp:
            plugin_dir = Path(tmp) / "x86_64-linux-gnu" / "ulogd"
            plugin_dir.mkdir(parents=True)
            (plugin_dir / "ulogd_output_JSON.so").write_text("")
            conf = ulogd_config(render_ulogd_conf(), (Path(tmp),))
            for name in ULOGD_PLUGINS:
                self.assertIn(f'plugin="{plugin_dir / name}"', conf)
            self.assertIn("stack=log1:NFLOG", conf)
            with self.assertRaises(FileNotFoundError):
                ulogd_config("[global]\n", (Path(tmp) / "empty",))

    def test_gate_refuses_a_plan_from_a_different_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "plan.json"
            plan = example_plan()
            path.write_text(plan.to_json())
            self.assertEqual(load_plan(path, plan.manifest_digest), plan)
            with self.assertRaisesRegex(PlanError, "run is sha256:"):
                load_plan(path, "sha256:" + "00" * 32)

    def test_gate_refuses_a_plan_without_the_never_list(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "plan.json"
            bare = compile_plan(concrete_manifest(), PINS, never=())
            path.write_text(bare.to_json())
            with self.assertRaisesRegex(PlanError, "never-list"):
                load_plan(path, bare.manifest_digest)


if __name__ == "__main__":
    unittest.main()
