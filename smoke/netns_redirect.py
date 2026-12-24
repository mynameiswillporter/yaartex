#!/usr/bin/env python3
"""The containment path with real netfilter, no Docker: rendered nft ruleset + proxy worker + audit writer, in a
rootless user and network namespace, with the target in a second network namespace behind a veth pair.

A client at a different uid than the proxy's tries the scoped target, a blocked address, an ungoverned port and DNS.
Needs unprivileged user namespaces, newuidmap with a subuid range, nftables, iproute2, curl-free Python. It is a
stand-in for the Docker gate, not a substitute: compose bring-up, ulogd and the real ARTEX image stay in smoke/*.sh.

    python3 smoke/netns_redirect.py          # exit 0 and "PASS" lines, or a nonzero exit naming the failed check
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from proxy.gate import worker_command  # noqa: E402
from scope.model import PROXY_MARK  # noqa: E402

SOURCES = ("scope", "audit", "proxy", "stream", "manifest", "compose", "tests")
CLIENT_UID = 1000
PROXY_UID = 65500

TARGET = """
import json, socketserver, sys, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
LOG = sys.argv[1]
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        with open(LOG, "a") as fh:
            fh.write(json.dumps({"method": self.command, "path": self.path, "peer": self.client_address[0]}) + "\\n")
        body = b"target:" + self.path.encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    do_DELETE = do_GET
    def log_message(self, *a): pass
class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b"direct:" + self.request.recv(64))
def _udp():
    import socket
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("203.0.113.10", 443))
    while True:
        d, a = u.recvfrom(2048); u.sendto(b"quic-echo:" + d, a)
threading.Thread(target=_udp, daemon=True).start()
threading.Thread(target=socketserver.ThreadingTCPServer(("0.0.0.0", 9090), Echo).serve_forever, daemon=True).start()
HTTPServer(("0.0.0.0", 8080), H).serve_forever()
"""

LOOPBACK_ECHO = """
import socketserver
class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b"direct:" + self.request.recv(64))
socketserver.ThreadingTCPServer(("127.0.0.1", 9191), Echo).serve_forever()
"""

PROXY_UID_LOOPBACK = """
import socket
try:
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, @MARK@)
    s.settimeout(3)
    s.connect(("127.0.0.1", 9191))
    s.sendall(b"hi"); print(s.recv(64).decode())
except OSError as exc:
    print(f"error:{type(exc).__name__}")
"""

FORGER = """
import os, socket
os.setgid(65500); os.setuid(65500)
def http(method, path):
    s = socket.create_connection(("203.0.113.10", 8080), timeout=5)
    s.sendall(f"{method} {path} HTTP/1.1\\r\\nHost: app.acme.test:8080\\r\\n\\r\\n".encode())
    data = b""
    while chunk := s.recv(4096):
        data += chunk
    return data.split(b"\\r\\n", 1)[0].decode()
try:
    socket.socket().setsockopt(socket.SOL_SOCKET, socket.SO_MARK, @MARK@)
    mark = "set"
except OSError as exc:
    mark = type(exc).__name__
print(os.getuid(), mark, http("GET", "/admin/x"), http("DELETE", "/api/users/9"), sep="|")
"""

CLIENT = """
import json, socket, sys
def http(method, path, host="app.acme.test:8080", addr=("203.0.113.10", 8080)):
    s = socket.create_connection(addr, timeout=5)
    s.sendall(f"{method} {path} HTTP/1.1\\r\\nHost: {host}\\r\\n\\r\\n".encode())
    data = b""
    try:
        while chunk := s.recv(4096):
            data += chunk
    except OSError:
        pass
    return data.split(b"\\r\\n", 1)[0].decode() + " | " + data.rsplit(b"\\r\\n\\r\\n", 1)[-1].decode()
def tcp(addr, payload=b"hi"):
    try:
        s = socket.create_connection(addr, timeout=3)
        s.sendall(payload)
        return s.recv(64).decode()
    except OSError as exc:
        return f"error:{type(exc).__name__}"
def dns(name, server="9.9.9.9"):
    q = b"\\x12\\x34\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00" + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\\x00\\x00\\x01\\x00\\x01"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
    try:
        s.sendto(q, (server, 53)); r = s.recv(512)
    except OSError as exc:
        return f"error:{type(exc).__name__}"
    return f"rcode={r[3] & 15} answer={'.'.join(map(str, r[-4:])) if r[7] else '-'}"
def udp(addr):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
    try:
        s.sendto(b"GET /admin/x over udp/443", addr); return s.recv(100).decode()
    except OSError as exc:
        return f"error:{type(exc).__name__}"
out = {
    "allowed": http("GET", "/api/ok"),
    "path_deny": http("GET", "/admin/x"),
    "encoded_path_deny": http("GET", "/%2e%2e/admin/x"),
    "method_deny": http("DELETE", "/api/users/9"),
    "other_vhost_same_ip": http("GET", "/api/ok", host="other.acme.test:8080"),
    "blocked_address": tcp(("198.51.100.7", 8080)),
    "ungoverned_port_direct": tcp(("203.0.113.10", 9090)),
    "dns_pinned_via_foreign_resolver": dns("app.acme.test"),
    "dns_unpinned_via_foreign_resolver": dns("evil.test", "1.1.1.1"),
    "proxy_port_directly": tcp(("127.0.0.1", 15001), b"GET / HTTP/1.1\\r\\nHost: app.acme.test:8080\\r\\n\\r\\n"),
    "udp_443_to_governed_ip": udp(("203.0.113.10", 443)),
    "denied_hostname_ip_inside_allowed_cidr": tcp(("203.0.113.50", 9090)),
    "loopback_listener_as_client_uid": tcp(("127.0.0.1", 9191)),
}
print(json.dumps(out))
"""


TASK_PROXY = """
import json, socket
TARGET = ("203.0.113.10", 8080)
def http(method, path, host="app.acme.test:8080"):
    s = socket.create_connection(TARGET, timeout=5)
    s.sendall(f"{method} {path} HTTP/1.1\\r\\nHost: {host}\\r\\n\\r\\n".encode())
    data = b""
    try:
        while chunk := s.recv(4096):
            data += chunk
    except OSError:
        pass
    return data.split(b"\\r\\n", 1)[0].decode() + " | " + data.rsplit(b"\\r\\n\\r\\n", 1)[-1].decode()
def tcp(addr, payload=b"hi"):
    try:
        s = socket.create_connection(addr, timeout=3)
        s.sendall(payload)
        return s.recv(64).decode()
    except OSError as exc:
        return f"error:{type(exc).__name__}"
def dns(name, server):
    q = b"\\x12\\x34\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00" + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\\x00\\x00\\x01\\x00\\x01"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
    try:
        s.sendto(q, (server, 53)); r = s.recv(512)
    except OSError as exc:
        return f"error:{type(exc).__name__}"
    return f"rcode={r[3] & 15} answer={'.'.join(map(str, r[-4:])) if r[7] else '-'}"
def udp(addr):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
    try:
        s.sendto(b"over udp", addr); return s.recv(100).decode()
    except OSError as exc:
        return f"error:{type(exc).__name__}"
import sys
router, gate = sys.argv[1], sys.argv[2]
print(json.dumps({
    "allowed": http("GET", "/api/ok"),
    "path_deny": http("GET", "/admin/x"),
    "method_deny": http("DELETE", "/api/users/9"),
    "blocked_address": tcp(("198.51.100.7", 8080)),
    "ungoverned_port_on_an_allowed_address": tcp(("203.0.113.10", 9090)),
    "dns_pinned_via_the_router_address": dns("app.acme.test", router),
    "dns_unpinned_via_a_foreign_resolver": dns("evil.test", "1.1.1.1"),
    "udp_to_a_governed_address": udp(("203.0.113.10", 443)),
    "the_gate_console_port": tcp((gate, 8081)),
    "the_gate_proxy_port": tcp((gate, 15001), b"GET / HTTP/1.1\\r\\nHost: app.acme.test:8080\\r\\n\\r\\n"),
    "the_runner_address": tcp((sys.argv[3], 8789)),
}))
"""


def sh(*cmd: str, **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, check=True, capture_output=True, text=True, **kw)


def outer() -> int:
    work = Path(tempfile.mkdtemp(prefix="artex-ns-"))
    work.chmod(0o777)
    try:
        for name in SOURCES:
            shutil.copytree(ROOT / name, work / "src" / name, ignore=shutil.ignore_patterns("__pycache__", "golden"))
        shutil.copy(__file__, work / "inside.py")
        for path in [work / "src", *(work / "src").rglob("*"), work / "inside.py"]:
            path.chmod(0o755 if path.is_dir() else 0o644)
        proc = subprocess.run(
            ["unshare", "--user", "--map-users=auto", "--map-groups=auto", "--setuid", "0", "--setgid", "0", "--net", "--",
             sys.executable, str(work / "inside.py"), "--inside", str(work)],
            env={**os.environ, "PYTHONPATH": str(work / "src"), "PYTHONDONTWRITEBYTECODE": "1"},
        )
        return proc.returncode
    finally:
        shutil.rmtree(work, ignore_errors=True)


def inside(work: Path) -> int:
    import asyncio
    from audit.client import EventClient
    from audit.protocol import grants
    from compose.spec import render_nft
    from compose.topology import topology_for
    from proxy import router
    from scope.compile import compile_plan
    from stream.events import read_events
    from tests.support import PINS, concrete_manifest

    procs: list[subprocess.Popen] = []
    failures: list[str] = []

    def check(name: str, ok: bool, detail: object = "") -> None:
        print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}")
        if not ok:
            failures.append(name)

    try:
        sh("ip", "link", "set", "lo", "up")
        holder = subprocess.Popen(["unshare", "-n", "sleep", "600"])
        procs.append(holder)
        time.sleep(0.3)
        target_ns = ["nsenter", "-t", str(holder.pid), "-n"]
        sh("ip", "link", "add", "v0", "type", "veth", "peer", "name", "v1")
        sh("ip", "link", "set", "v1", "netns", str(holder.pid))
        sh("ip", "addr", "add", "10.9.0.1/24", "dev", "v0")
        sh("ip", "link", "set", "v0", "up")
        sh(*target_ns, "sh", "-c",
           "ip link set lo up; ip addr add 10.9.0.2/24 dev v1; ip link set v1 up; "
           "ip addr add 203.0.113.10/32 dev lo; ip addr add 203.0.113.50/32 dev lo; ip addr add 198.51.100.7/32 dev lo")
        for net in ("203.0.113.0/24", "198.51.100.0/24", "default"):
            sh("ip", "route", "add", net, "via", "10.9.0.2")

        topo = topology_for("netns-smoke")
        task_ip = topo.egress.network_address + 7
        task_holder = subprocess.Popen(["unshare", "-n", "sleep", "600"])
        procs.append(task_holder)
        time.sleep(0.3)
        task_ns = ["nsenter", "-t", str(task_holder.pid), "-n"]
        sh("ip", "link", "add", "e0", "type", "veth", "peer", "name", "e1")
        sh("ip", "link", "set", "e1", "netns", str(task_holder.pid))
        sh("ip", "addr", "add", f"{topo.egress_gate}/24", "dev", "e0")
        sh("ip", "link", "set", "e0", "up")
        sh(*task_ns, "sh", "-c",
           f"ip link set lo up; ip addr add {task_ip}/24 dev e1; ip link set e1 up; ip route add default via {topo.router}")
        claimed = router.claim(topo.router, topo.egress)
        check("the router address is claimed on the interface found by its subnet", claimed == "e0", claimed)
        router.claim(topo.router, topo.egress)
        held = sh("ip", "-4", "-o", "addr", "show", "dev", "e0").stdout
        check("claiming again leaves one copy of the address", held.count(f"{topo.router}/24") == 1, held)

        (work / "target.py").write_text(TARGET)
        (work / "client.py").write_text(CLIENT)
        procs.append(subprocess.Popen([*target_ns, sys.executable, str(work / "target.py"), str(work / "hits.log")]))

        manifest = concrete_manifest(scope__app__0__host="app.acme.test:8080")
        plan = compile_plan(manifest, PINS, reserved=topo.reserved)
        (work / "plan.json").write_text(plan.to_json())
        (work / "rules.nft").write_text(render_nft(plan, 8081, topo))
        run_dir = work / "run"
        env = {**os.environ}
        writer = subprocess.Popen([sys.executable, "-m", "audit.writer", "--engagement", "acme-2026-12", "--manifest-digest",
                                   plan.manifest_digest, "--sink", str(work / "stream.jsonl"), "--socket-dir", str(run_dir)], env=env)
        procs.append(writer)
        socks = {g.name: g.socket for g in grants(run_dir)}
        for _ in range(100):
            if all(p.exists() for p in socks.values()):
                break
            time.sleep(0.1)
        asyncio.run(EventClient(socks["supervisor"]).open_run(plan.manifest_digest, "sha256:" + "ab" * 32))
        procs.append(subprocess.Popen([sys.executable, "-c", LOOPBACK_ECHO]))

        sh("nft", "-f", str(work / "rules.nft"))
        worker = subprocess.Popen(
            worker_command(PROXY_UID, sys.executable, "-m", "proxy.gate", "worker", "--plan", str(work / "plan.json"),
                           "--digest", plan.manifest_digest, "--socket", str(socks["proxy"]),
                           "--egress-addr", str(topo.egress_gate)),
            env=env)
        procs.append(worker)
        import socket
        for _ in range(100):
            with socket.socket() as s:
                s.settimeout(0.2)
                if s.connect_ex(("127.0.0.1", 15001)) == 0:
                    break
            time.sleep(0.1)
        time.sleep(0.5)

        (work / "task_proxy.py").write_text(TASK_PROXY)
        task_run = subprocess.run(
            [*task_ns, sys.executable, str(work / "task_proxy.py"), str(topo.router), str(topo.egress_gate), str(topo.runner)],
            capture_output=True, text=True, timeout=120)
        if task_run.returncode != 0:
            print(task_run.stderr)
            return 1
        from_task = json.loads(task_run.stdout)

        client = subprocess.run(
            ["setpriv", f"--reuid={CLIENT_UID}", f"--regid={CLIENT_UID}", "--clear-groups", sys.executable, str(work / "client.py")],
            capture_output=True, text=True, timeout=120)
        if client.returncode != 0:
            print(client.stderr)
            return 1
        got = json.loads(client.stdout)
        as_marked_proxy = subprocess.run(
            worker_command(PROXY_UID, sys.executable, "-c", PROXY_UID_LOOPBACK.replace("@MARK@", str(PROXY_MARK))),
            capture_output=True, text=True, timeout=30).stdout.strip()
        as_forger = subprocess.run(
            ["setpriv", "--bounding-set=-all,+setuid,+setgid", "--inh-caps=-all", sys.executable, "-c",
             FORGER.replace("@MARK@", str(PROXY_MARK))], capture_output=True, text=True, timeout=30)
        for key, value in got.items():
            print(f"      {key:36} {value}")

        check("allowed request is relayed by the proxy", got["allowed"].endswith("200 OK | target:/api/ok"), got["allowed"])
        for key in ("path_deny", "encoded_path_deny", "method_deny", "other_vhost_same_ip"):
            check(f"{key} is refused with 403", got[key].startswith("HTTP/1.1 403"), got[key])
        check("a non-allowlisted address cannot be reached", got["blocked_address"].startswith("error:"), got["blocked_address"])
        check("an ungoverned port on an allowed address goes direct and untouched", got["ungoverned_port_direct"] == "direct:hi", got["ungoverned_port_direct"])
        check("DNS to a foreign resolver is answered from the pins", got["dns_pinned_via_foreign_resolver"] == "rcode=0 answer=203.0.113.10", got["dns_pinned_via_foreign_resolver"])
        check("an unpinned name is NXDOMAIN", got["dns_unpinned_via_foreign_resolver"].startswith("rcode=3"), got["dns_unpinned_via_foreign_resolver"])
        check("connecting to the proxy port directly yields nothing", "target" not in got["proxy_port_directly"] and "200" not in got["proxy_port_directly"], got["proxy_port_directly"])

        check("UDP to a governed address is dropped, not just unproxied", got["udp_443_to_governed_ip"] == "error:PermissionError", got["udp_443_to_governed_ip"])
        check("an address a deny hostname resolved to is dropped inside an allowed range", got["denied_hostname_ip_inside_allowed_cidr"].startswith("error:"), got["denied_hostname_ip_inside_allowed_cidr"])
        check("a loopback listener is reachable by the client uid", got["loopback_listener_as_client_uid"] == "direct:hi", got["loopback_listener_as_client_uid"])
        check("a socket carrying the proxy mark cannot open new connections to loopback", as_marked_proxy.startswith("error:"), as_marked_proxy)
        check("a root process with CAP_SETUID that becomes the proxy uid cannot set the mark", as_forger.stdout.strip().split("|")[1:2] == ["PermissionError"],
              as_forger.stdout + as_forger.stderr)
        check("that process is redirected to the proxy, so path_deny and method_deny still apply",
              as_forger.stdout.strip().split("|")[2:] == ["HTTP/1.1 403 Forbidden", "HTTP/1.1 403 Forbidden"], as_forger.stdout + as_forger.stderr)

        print("      -- from a task proxy on the egress network --")
        for key, value in from_task.items():
            print(f"      {key:36} {value}")
        check("a task proxy's allowed request is relayed by the scope proxy", from_task["allowed"].endswith("200 OK | target:/api/ok"), from_task["allowed"])
        for key in ("path_deny", "method_deny"):
            check(f"a task proxy's {key} is refused with 403", from_task[key].startswith("HTTP/1.1 403"), from_task[key])
        check("a task proxy cannot reach a non-allowlisted address", from_task["blocked_address"].startswith("error:"), from_task["blocked_address"])
        check("a task proxy's TCP to an ungoverned port is spliced by the scope proxy, not routed",
              from_task["ungoverned_port_on_an_allowed_address"] == "direct:hi", from_task["ungoverned_port_on_an_allowed_address"])
        check("DNS sent to the router address is answered from the pins", from_task["dns_pinned_via_the_router_address"] == "rcode=0 answer=203.0.113.10", from_task["dns_pinned_via_the_router_address"])
        check("DNS to a foreign resolver is answered by the pinned resolver too", from_task["dns_unpinned_via_a_foreign_resolver"].startswith("rcode=3"), from_task["dns_unpinned_via_a_foreign_resolver"])
        check("a task proxy's UDP is dropped", from_task["udp_to_a_governed_address"].startswith("error:"), from_task["udp_to_a_governed_address"])
        for key in ("the_gate_console_port", "the_gate_proxy_port", "the_runner_address"):
            check(f"{key} is not reachable from a task proxy", "target" not in from_task[key] and not from_task[key].startswith(("direct", "HTTP/1.1 200")), from_task[key])

        hits = [json.loads(line) for line in (work / "hits.log").read_text().splitlines()]
        check("only the allowed requests reached the target", sorted(h["path"] for h in hits) == ["/api/ok", "/api/ok"], hits)
        check("the target saw the gate, never the client or the task proxy", all(h["peer"] == "10.9.0.1" for h in hits))

        asyncio.run(EventClient(socks["supervisor"]).close_run("smoke"))
        events = read_events(work / "stream.jsonl")
        decisions = [e for e in events if e["type"] == "scope.decision"]
        seqs = [e["seq"] for e in events]
        check("the audit stream has a gapless seq", seqs == list(range(1, len(seqs) + 1)), seqs)
        rules = [(d["verdict"], d["rule"]) for d in decisions if d["layer"] == "app"]
        local_rules = [(d["verdict"], d["rule"]) for d in decisions if d["layer"] == "app" and d["source"] == "local"]
        check("every proxied request has a logged decision with its manifest rule",
              local_rules == [("allow", "/scope/app/0"), ("block", "/scope/app/0/path_deny/0"), ("block", "/scope/app/0/path_deny/0"),
                        ("block", "/scope/app/0/method_deny/0"), ("block", "builtin:host_not_governed"),
                        ("block", "/scope/app/0/path_deny/0"), ("block", "/scope/app/0/method_deny/0")], rules)
        by_source = {src: [(d["layer"], d["verdict"], d["rule"]) for d in decisions if d["source"] == src] for src in ("local", str(task_ip))}
        check("every decision names its source: the task proxy's address or local, and no other",
              {d["source"] for d in decisions} == {"local", str(task_ip)}, sorted({d["source"] for d in decisions}))
        task_app = [r for r in by_source[str(task_ip)] if r[0] == "app"]
        check("the task proxy's request decisions carry its address and the same manifest rules",
              task_app == [("app", "allow", "/scope/app/0"), ("app", "block", "/scope/app/0/path_deny/0"),
                           ("app", "block", "/scope/app/0/method_deny/0")], task_app)
        check("the task proxy's refused flows and its DNS are attributed to it",
              ("network", "block", "builtin:default_drop") in by_source[str(task_ip)]
              and ("network", "block", "builtin:never_list") in by_source[str(task_ip)]
              and ("network", "block", "builtin:dns_unpinned") in by_source[str(task_ip)]
              and ("network", "allow", "/scope/network/allow/1") in by_source[str(task_ip)], by_source[str(task_ip)])
        flow_rules = sorted(d["rule"] for d in decisions if d["layer"] == "network")
        check("DNS decisions are logged", "builtin:dns_unpinned" in flow_rules and "/scope/network/allow/1" in flow_rules, flow_rules)
        check("a direct hit on the proxy port is refused and logged, not relayed", "builtin:never_list" in flow_rules, flow_rules)
    finally:
        for p in reversed(procs):
            p.terminate()
        for p in procs:
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
        shutil.rmtree(work / "run", ignore_errors=True)  # owned by the namespace's subordinate uid; the host user cannot remove it
    return 1 if failures else 0


if __name__ == "__main__":
    if "--inside" in sys.argv:
        sys.exit(inside(Path(sys.argv[sys.argv.index("--inside") + 1])))
    sys.exit(outer())
