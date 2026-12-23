"""Gate entrypoint. A root supervisor owns the nft ruleset; the proxy worker runs as an unprivileged uid.

supervisor: load rules, start ulogd and the worker, then wait. Any of worker exit, SIGTERM/SIGUSR1 (the kill switch) or
the time-box deadline replaces the ruleset with deny-all and exits. A dead proxy cannot leave the allowlist open.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import logging
import os
import signal
import socket
import subprocess
import sys
import time
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from typing import Callable

from audit.client import AuditUnavailable, EventClient
from proxy import dns, flow, router, tls
from proxy.decisions import DecisionLog
from scope.model import Decision, LOCAL, Layer, RuleId, TargetClass, Verdict, parse_source
from scope.never import NEVER_NETS
from scope.plan import PlanError, ScopePlan

log = logging.getLogger("gate")

READY = Path("/run/gate/ready")
NETLOG = Path("/run/gate/netlog.jsonl")
PROXY_PORT = 15001
DNS_PORT = 5353
MAX_UNPARSED_RECORDS = 3


def load_plan(path: Path, expected_digest: str) -> ScopePlan:
    """The proxy refuses to start on a plan from a different manifest than the run's."""
    plan = ScopePlan.from_json(path.read_text())
    if plan.manifest_digest != expected_digest:
        raise PlanError(f"scope plan is for {plan.manifest_digest}, run is {expected_digest}")
    if missing := [n for n in NEVER_NETS if n not in plan.nets.never]:
        raise PlanError(f"scope plan lacks the never-list entries {[str(n) for n in missing]}")
    return plan


def _first(rec: dict, *keys: str):
    for key in keys:
        if key in rec:
            return rec[key]
    raise KeyError(keys[0])


def parse_netlog_line(line: str) -> Decision | None:
    """One ulogd2 JSON record from an nft `log group 7 prefix "<S|F>:<allow|block>:<rule>"` rule. `S` is the gate
    namespace's own traffic and `F` a packet a task proxy sent across the egress network, whose `src_ip` is the source.
    Ulogd 2.0.8 as packaged by Debian names the fields `dest_ip` and `dest_port`; the dotted `ip.daddr` and `tcp.dport`
    forms are kept for builds that use them, with the address as a string or an integer."""
    try:
        rec = json.loads(line)
        marker, verdict, rule = rec["oob.prefix"].strip().split(":", 2)
        addr = _first(rec, "dest_ip", "ip.daddr", "ip.daddr.str")
        addr = str(IPv4Address(addr)) if isinstance(addr, int) else str(IPv4Address(str(addr)))
        proto_no = int(rec.get("ip.protocol", 0))
        proto = {6: "tcp", 17: "udp", 1: "icmp"}.get(proto_no, str(proto_no))
        port = rec.get("dest_port", rec.get("tcp.dport", rec.get("udp.dport", 0)))
        dest = f"{addr}:{port}/{proto}" if port else f"{addr}/{proto}"
        if marker not in ("S", "F"):
            return None
        source = LOCAL if marker == "S" else parse_source(str(_first(rec, "src_ip", "ip.saddr", "ip.saddr.str")))
        target = TargetClass.THIRD_PARTY if rule.startswith("builtin:") else TargetClass.TARGET
        return Decision(dest, target, Layer.NETWORK, Verdict(verdict), RuleId(rule), source)
    except (KeyError, ValueError, TypeError, AttributeError):
        return None


def worker_command(uid: int, *argv: str) -> list[str]:
    return ["setpriv", f"--reuid={uid}", f"--regid={uid}", "--clear-groups",
            "--inh-caps=-all,+net_admin", "--ambient-caps=-all,+net_admin", *argv]


ULOGD_PLUGINS = ("ulogd_inppkt_NFLOG.so", "ulogd_raw2packet_BASE.so", "ulogd_filter_IP2STR.so", "ulogd_output_JSON.so")


def ulogd_config(body: str, search_roots: tuple[Path, ...] = (Path("/usr/lib"),)) -> str:
    """The rendered stack body with `plugin=` lines for wherever this image installed ulogd's plugins."""
    for root in search_roots:
        found = next(root.rglob("ulogd_output_JSON.so"), None)
        if found is not None:
            plugins = "".join(f'plugin="{found.parent / name}"\n' for name in ULOGD_PLUGINS)
            return body.replace("[global]\n", f"[global]\n{plugins}", 1)
    raise FileNotFoundError("ulogd's JSON output plugin is not installed in this image")


async def tail(path: Path, log_: DecisionLog, on_gap: Callable[[str], None], max_unparsed: int = MAX_UNPARSED_RECORDS) -> None:
    unparsed = 0
    while not path.exists():
        await asyncio.sleep(0.2)
    with open(path, encoding="utf-8") as fh:
        fh.seek(0, os.SEEK_END)
        while True:
            line = fh.readline()
            if not line.endswith("\n"):
                await asyncio.sleep(0.05)
                continue
            decision = parse_netlog_line(line)
            if decision is None:
                unparsed += 1
                print(f"gate: unreadable ulogd record {unparsed} of {max_unparsed}: {line.strip()[:300]}", file=sys.stderr, flush=True)
                if unparsed >= max_unparsed:
                    on_gap(f"{unparsed} ulogd records this parser cannot read, so network decisions are missing from the audit stream")
                continue
            await log_.record_after_the_fact(decision)


async def run_worker(args: argparse.Namespace) -> None:
    plan = load_plan(args.plan, args.digest)
    client = EventClient(args.socket)

    def on_gap(why: str) -> None:
        print(f"gate halting: {why}", file=sys.stderr, flush=True)
        os._exit(3)

    decisions = DecisionLog(client, on_gap)
    leaves = tls.load_leaves(args.leaf_dir, sorted(plan.app)) if args.leaf_dir else {}
    with socket.socket() as probe:
        flow.mark_socket(probe)
    connect = flow.make_connect(tls.upstream_context(args.upstream_ca), plan.nets.never, mark=True)
    deps = flow.FlowDeps(plan, decisions, flow.netfilter_original_dst, connect, leaves)
    local = await flow.serve(deps, "127.0.0.1", PROXY_PORT)
    task_proxies = await flow.serve(deps, str(args.egress_addr), PROXY_PORT, attribute_peer=True)
    await dns.serve(plan, decisions, "127.0.0.1", DNS_PORT)
    await dns.serve(plan, decisions, str(args.egress_addr), DNS_PORT, attribute_peer=True)
    await client.ping()
    await asyncio.gather(tail(NETLOG, decisions, on_gap), local.task, task_proxies.task)


def supervise(args: argparse.Namespace) -> int:
    plan = load_plan(args.plan, args.digest)
    rules = args.rules.read_text()
    sh = lambda *cmd: subprocess.run(cmd, check=True)
    iface = router.claim(args.router, args.egress_subnet)
    print(f"gate holds {args.router} on {iface}", file=sys.stderr, flush=True)
    sh("nft", "-f", str(args.rules))
    READY.parent.mkdir(parents=True, exist_ok=True)
    ulogd_conf = READY.parent / "ulogd.conf"
    ulogd_conf.write_text(ulogd_config(args.ulogd_conf.read_text()))
    ulogd = subprocess.Popen(["ulogd", "-c", str(ulogd_conf)])
    worker = subprocess.Popen(worker_command(
        args.proxy_uid, sys.executable, "-m", "proxy.gate", "worker", "--plan", str(args.plan), "--digest", args.digest,
        "--socket", str(args.socket), "--egress-addr", str(args.egress_addr),
        *(["--leaf-dir", str(args.leaf_dir)] if args.leaf_dir else []),
        *(["--upstream-ca", str(args.upstream_ca)] if args.upstream_ca else []),
    ))
    READY.write_text(hashlib.sha256(rules.encode()).hexdigest())
    stop = []
    for sig in (signal.SIGTERM, signal.SIGUSR1, signal.SIGINT):
        signal.signal(sig, lambda s, _f: stop.append(signal.Signals(s).name))
    deadline = plan.time_box[1].timestamp()
    why = "worker exited"
    while worker.poll() is None:
        if stop:
            why = f"operator signal {stop[0]}"
            break
        if ulogd.poll() is not None:
            why = "ulogd exited, so network decisions would leave the audit stream"
            break
        if time.time() >= deadline:
            why = "time box ended"
            break
        time.sleep(0.2)
    READY.unlink(missing_ok=True)
    sh("nft", "-f", str(args.deny_all))
    print(f"gate halted: {why}; egress is deny-all", file=sys.stderr, flush=True)
    for proc in (worker, ulogd):
        proc.terminate()
    return 0 if stop else 1


def health(args: argparse.Namespace) -> int:
    """Healthy means the rendered ruleset is the loaded one, the proxy is listening, and the audit writer answers."""
    if not (READY.exists() and READY.read_text() == args.rules_sha):
        return 1
    try:
        for addr in ("127.0.0.1", str(args.egress_addr)):
            socket.create_connection((addr, PROXY_PORT), timeout=1).close()
        asyncio.run(EventClient(args.socket, timeout_s=1).ping())
    except (OSError, AuditUnavailable):
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="proxy.gate")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("supervise", "worker"):
        p = sub.add_parser(name)
        p.add_argument("--plan", type=Path, required=True)
        p.add_argument("--digest", required=True)
        p.add_argument("--socket", type=Path, required=True)
        p.add_argument("--leaf-dir", type=Path)
        p.add_argument("--upstream-ca", type=Path)
        p.add_argument("--egress-addr", type=IPv4Address, required=True)
        if name == "supervise":
            p.add_argument("--rules", type=Path, required=True)
            p.add_argument("--deny-all", type=Path, required=True)
            p.add_argument("--ulogd-conf", type=Path, required=True)
            p.add_argument("--proxy-uid", type=int, required=True)
            p.add_argument("--egress-subnet", type=IPv4Network, required=True)
            p.add_argument("--router", type=IPv4Address, required=True)
    h = sub.add_parser("health")
    h.add_argument("--socket", type=Path, required=True)
    h.add_argument("--rules-sha", required=True)
    h.add_argument("--egress-addr", type=IPv4Address, required=True)
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO)
    if args.cmd == "health":
        return health(args)
    try:
        if args.cmd == "supervise":
            return supervise(args)
        asyncio.run(run_worker(args))
    except PlanError as exc:
        print(f"refusing to start: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
