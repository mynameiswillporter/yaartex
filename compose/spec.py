"""Pure renderers: manifest-derived plan in, compose document, nft ruleset and gate config out. No I/O."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from typing import Mapping

import yaml

from compose.image import FORCED_ENV, ImageProfile, ProfileInvalid, check_profile, render_env
from compose.topology import RUNNER_PORT, WAN_GW_PRIORITY, Topology, topology_for
from scope.model import DEFAULT_DROP, NEVER_LIST, PROXY_MARK, RuleId, UDP_DROP
from scope.never import NEVER_NETS, overlapping
from scope.plan import ScopePlan

PROXY_UID = 65500
PROXY_PORT = 15001
DNS_PORT = 5353
NFLOG_GROUP = 7
FORWARD_LOG_RATE = "20/second burst 50 packets"
MAX_LOG_PREFIX = 63
IN_GATE = Path("/etc/artex")
LEAF_IN_GATE = Path("/etc/artex-leaf")
UPSTREAM_CA_IN_GATE = Path("/etc/artex-upstream-ca.pem")
SOCKET_DIR = Path("/run/audit")
PG_INIT_NAME = "pg-init-app-role.sh"
PG_INIT_IN_IMAGE = Path("/docker-entrypoint-initdb.d") / PG_INIT_NAME
PG_HBA_NAME = "pg_hba.conf"
PG_HBA_IN_IMAGE = Path("/etc/artex-postgres") / PG_HBA_NAME
DOCKER_SOCK_IN_RUNNER = Path("/var/run/docker.sock")
DOCKER_SOCK_IN_BROKER = Path("/var/run/docker.sock")
BROKER_PLAN_NAME = "broker-plan.json"
BROKER_PLAN_IN_BROKER = IN_GATE / BROKER_PLAN_NAME
BROKER_RUN = Path("/run/broker")
BROKER_SOCK_IN_BROKER = BROKER_RUN / "docker.sock"
BROKER_AUDIT_SOCKET = SOCKET_DIR / "broker" / "audit.sock"
DATA_IN_PANEL = Path("/app/data")
TASKS_IN_RUNNER = DATA_IN_PANEL / "tasks"
AUDIT_IN_RUNNER = DATA_IN_PANEL / "egress-audit"
RUNNER_ONLY_ENV = {"ARTEX_LANDLOCK": "required", "ARTEX_RUNNER_BACKEND": "docker"}


class RenderError(ValueError):
    pass


@dataclass(frozen=True)
class Layout:
    """Where one engagement's files live on the host."""
    root: Path

    @property
    def config(self) -> Path: return self.root / "config"
    @property
    def leaf(self) -> Path: return self.root / "leaf"
    @property
    def run(self) -> Path: return self.root / "run"
    @property
    def audit(self) -> Path: return self.root / "audit"
    @property
    def secrets(self) -> Path: return self.root / "secrets"
    @property
    def data(self) -> Path: return self.root / "data"
    @property
    def tasks(self) -> Path: return self.data / "tasks"
    @property
    def egress_audit(self) -> Path: return self.data / "egress-audit"
    @property
    def bundles(self) -> Path: return self.root / "bundles"
    @property
    def stream(self) -> Path: return self.audit / "stream.jsonl"
    @property
    def supervisor_socket(self) -> Path: return self.run / "supervisor" / "audit.sock"


@dataclass(frozen=True)
class StackSpec:
    plan_json: str
    compose_yaml: str
    rules_nft: str
    deny_all_nft: str
    ulogd_conf: str
    pg_init: str
    pg_hba: str
    broker_plan_json: str

    @property
    def files(self) -> dict[str, str]:
        return {
            "scope-plan.json": self.plan_json,
            "compose.yml": self.compose_yaml,
            "rules.nft": self.rules_nft,
            "deny-all.nft": self.deny_all_nft,
            "ulogd.conf": self.ulogd_conf,
            PG_INIT_NAME: self.pg_init,
            PG_HBA_NAME: self.pg_hba,
            BROKER_PLAN_NAME: self.broker_plan_json,
        }

    @property
    def spec_hash(self) -> str:
        """Over every rendered file, so two specs with the same hash run the same stack. Secrets are not in any of them."""
        h = hashlib.sha256()
        for name, text in sorted(self.files.items()):
            h.update(name.encode() + b"\0" + text.encode() + b"\0")
        return h.hexdigest()


def _prefix(verdict: str, rule: RuleId, origin: str = "S") -> str:
    text = f"{origin}:{verdict}:{rule.render()}"
    if len(text.encode()) > MAX_LOG_PREFIX:
        raise RenderError(f"rule id too long for an nflog prefix ({MAX_LOG_PREFIX} bytes): {rule.render()}")
    return text


def _set(name: str, kind: str, elements: list[str], flags: str = "") -> list[str]:
    flag_line = f"        flags {flags}\n" if flags else ""
    if flags == "interval":
        flag_line += "        auto-merge\n"
    body = f"        elements = {{ {', '.join(elements)} }}\n" if elements else ""
    return [f"    set {name} {{\n        type {kind}\n{flag_line}{body}    }}"]


def render_nft(plan: ScopePlan, console_port: int, topo: Topology) -> str:
    """The `out` chain accepts `ip daddr 127.0.0.0/8` as well as `oifname "lo"`: a packet that nat_out redirected still
    reports its original output interface to the filter hook, so only its rewritten destination shows it is local.

    With ip_forward at 0 the kernel drops any other packet before the forward hook, so `pre_filter` logs and drops them
    first, where the audit stream can see them. Rules match the egress subnet, not an interface name, because Docker
    swaps interface names across restarts."""
    mgmt_gateway = str(topo.wan_gateway)
    gateway = IPv4Network(f"{mgmt_gateway}/32")
    egress, runner = topo.egress, topo.runner
    if missing := [n for n in NEVER_NETS if n not in plan.nets.never]:
        raise RenderError(f"the plan lacks the never-list entries {[str(n) for n in missing]}")
    for net, _, _ in plan.nets.allow:
        if hit := overlapping(net, (*plan.nets.never, gateway)):
            raise RenderError(f"allow network {net} overlaps {hit}, which no scope may reach")
    never = sorted({*plan.nets.never, gateway}, key=lambda n: (n.network_address, n.prefixlen))
    allow = sorted({str(n) for n, _, _ in plan.nets.allow}, key=lambda s: (IPv4Address(s.split("/")[0]), s))
    deny = [str(n) for n, _ in plan.nets.deny]
    governed = [f"{ip} . {port}" for ip, port in sorted(plan.nets.governed)]
    deny_rules = [
        f'        ip daddr {n} log group {NFLOG_GROUP} prefix "{_prefix("block", r)}" drop' for n, r in plan.nets.deny
    ]
    allow_rules = [
        f'        ip daddr {n} ct state new log group {NFLOG_GROUP} prefix "{_prefix("allow", r)}" accept'
        for n, r, _ in plan.nets.allow
    ]
    lines = [
        "table inet artex",
        "delete table inet artex",
        "table inet artex {",
        *_set("allow4", "ipv4_addr", allow, "interval"),
        *_set("deny4", "ipv4_addr", deny, "interval"),
        *_set("never4", "ipv4_addr", [str(n) for n in never], "interval"),
        *_set("governed4", "ipv4_addr . inet_service", governed),
        "",
        "    chain nat_out {",
        "        type nat hook output priority -100; policy accept;",
        f"        meta mark {PROXY_MARK:#x} return",
        f"        udp dport 53 redirect to :{DNS_PORT}",
        f"        tcp dport 53 redirect to :{DNS_PORT}",
        '        oifname "lo" return',
        "        ip daddr @deny4 return",
        f"        ip daddr . tcp dport @governed4 redirect to :{PROXY_PORT}",
        "    }",
        "",
        "    chain nat_pre {",
        "        type nat hook prerouting priority -100; policy accept;",
        f"        ip saddr {egress} udp dport 53 redirect to :{DNS_PORT}",
        f"        ip saddr {egress} tcp dport 53 redirect to :{DNS_PORT}",
        f"        ip saddr {egress} meta l4proto tcp redirect to :{PROXY_PORT}",
        "    }",
        "",
        "    chain pre_filter {",
        "        type filter hook prerouting priority -50; policy accept;",
        f"        ip saddr {egress} meta l4proto tcp return",
        f"        ip saddr {egress} udp dport {{ 53, {DNS_PORT} }} return",
        f'        ip saddr {egress} ct state new limit rate {FORWARD_LOG_RATE} log group {NFLOG_GROUP} prefix "{_prefix("block", DEFAULT_DROP, "F")}"',
        f"        ip saddr {egress} drop",
        "    }",
        "",
        "    chain forward {",
        "        type filter hook forward priority 0; policy drop;",
        "    }",
        "",
        "    chain out {",
        "        type filter hook output priority 0; policy drop;",
        f'        meta mark {PROXY_MARK:#x} ip daddr 127.0.0.0/8 ct state new log group {NFLOG_GROUP} prefix "{_prefix("block", NEVER_LIST)}" drop',
        '        oifname "lo" accept',
        "        ip daddr 127.0.0.0/8 accept",
        "        meta nfproto ipv6 drop",
        "        ct state established,related accept",
        f"        ip daddr {runner} tcp dport {RUNNER_PORT} accept",
        f'        ip daddr @never4 log group {NFLOG_GROUP} prefix "{_prefix("block", NEVER_LIST)}" drop',
        f'        meta l4proto udp log group {NFLOG_GROUP} prefix "{_prefix("block", UDP_DROP)}" drop',
        *deny_rules,
        f"        meta mark {PROXY_MARK:#x} ip daddr @allow4 accept",
        *allow_rules,
        f'        log group {NFLOG_GROUP} prefix "{_prefix("block", RuleId("builtin:default_drop"))}" drop',
        "    }",
        "",
        "    chain in {",
        "        type filter hook input priority 0; policy drop;",
        '        iifname "lo" accept',
        "        ct state established,related accept",
        f"        ip saddr {mgmt_gateway} tcp dport {console_port} accept",
        f"        ip saddr {egress} tcp dport {PROXY_PORT} accept",
        f"        ip saddr {egress} udp dport {DNS_PORT} accept",
        f"        ip saddr {egress} tcp dport {DNS_PORT} accept",
        "    }",
        "}",
    ]
    return "\n".join(lines) + "\n"


def render_deny_all() -> str:
    return "\n".join([
        "table inet artex",
        "delete table inet artex",
        "table inet artex {",
        "    chain forward {",
        "        type filter hook forward priority 0; policy drop;",
        "    }",
        "",
        "    chain out {",
        "        type filter hook output priority 0; policy drop;",
        '        oifname "lo" accept',
        "    }",
        "    chain in {",
        "        type filter hook input priority 0; policy drop;",
        '        iifname "lo" accept',
        "    }",
        "}",
        "",
    ])


def render_pg_init() -> str:
    """Runs once, as the Postgres superuser, on an empty data directory. ARTEX gets a role that owns its database and
    nothing cluster-wide, so a SQL injection or a rogue tool call cannot COPY ... PROGRAM its way out of the container."""
    return "\n".join([
        "#!/bin/sh",
        'psql -v ON_ERROR_STOP=1 -v app="$ARTEX_APP_ROLE" -v pw="$ARTEX_APP_PASSWORD" -v db="$POSTGRES_DB" \\',
        '  --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<\'SQL\'',
        "CREATE ROLE :\"app\" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'pw';",
        'ALTER DATABASE :"db" OWNER TO :"app";',
        "REVOKE ALL ON DATABASE :\"db\" FROM PUBLIC;",
        "SQL",
        "",
    ])


def render_pg_hba() -> str:
    """The image's entrypoint skips initdb once PG_VERSION exists, so POSTGRES_INITDB_ARGS never reaches an old volume."""
    return "\n".join([
        "local all all scram-sha-256",
        "host all all 127.0.0.1/32 scram-sha-256",
        "",
    ])


def render_ulogd_conf(log_path: str = "/run/gate/netlog.jsonl") -> str:
    """Stack body only. The gate prepends `plugin=` lines for whatever directory the image installed ulogd's plugins in."""
    return "\n".join([
        "[global]",
        'logfile="syslog"',
        "stack=log1:NFLOG,base1:BASE,ip2str1:IP2STR,json1:JSON",
        "",
        "[log1]",
        f"group={NFLOG_GROUP}",
        "",
        "[json1]",
        f'file="{log_path}"',
        "sync=1",
        "",
    ])


def _bind(source: Path | str, target: Path | str, read_only: bool = True) -> dict:
    return {"type": "bind", "source": str(source), "target": str(target), "read_only": read_only}


def render_compose(
    plan: ScopePlan,
    engagement_id: str,
    profile: ImageProfile,
    layout: Layout,
    *,
    artex_image: str,
    gate_image: str,
    bundle_sources: Mapping[str, str],
    console_bind: str,
    upstream_ca: Path | None,
    uid: int,
    gid: int,
    rules_sha: str,
    plain_env: Mapping[str, str],
    docker_sock: Path,
) -> dict:
    if profile.uid == PROXY_UID:
        raise RenderError("the ARTEX uid equals the proxy uid, which would exempt ARTEX from the redirect")
    try:
        check_profile(profile)
        env = render_env(profile, plain_env)
    except ProfileInvalid as exc:
        raise RenderError(str(exc)) from exc
    topo = topology_for(engagement_id)
    digest = plan.manifest_digest
    proxy_socket = SOCKET_DIR / "proxy" / "audit.sock"
    gate_mounts = [
        _bind(layout.config, IN_GATE),
        _bind(layout.leaf, LEAF_IN_GATE),
        _bind(layout.run / "proxy", SOCKET_DIR / "proxy", read_only=False),
    ]
    gate_cmd = [
        "python", "-m", "proxy.gate", "supervise",
        "--plan", str(IN_GATE / "scope-plan.json"), "--digest", digest, "--socket", str(proxy_socket),
        "--leaf-dir", str(LEAF_IN_GATE), "--rules", str(IN_GATE / "rules.nft"),
        "--deny-all", str(IN_GATE / "deny-all.nft"), "--ulogd-conf", str(IN_GATE / "ulogd.conf"),
        "--proxy-uid", str(PROXY_UID),
        "--egress-subnet", str(topo.egress), "--router", str(topo.router), "--egress-addr", str(topo.egress_gate),
    ]
    if upstream_ca is not None:
        gate_mounts.append(_bind(upstream_ca, UPSTREAM_CA_IN_GATE))
        gate_cmd += ["--upstream-ca", str(UPSTREAM_CA_IN_GATE)]
    artex_caps: dict = {"cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"]}
    if profile.cap_add:
        artex_caps["cap_add"] = sorted(profile.cap_add)
    ca_target = profile.trust_bundles[0]
    broker_sock_host = layout.run / "broker-sock" / "docker.sock"
    return {
        "name": f"artex-{engagement_id}",
        "services": {
            "gate": {
                "image": gate_image,
                "command": gate_cmd,
                "cap_drop": ["ALL"],
                "cap_add": ["NET_ADMIN", "SETUID", "SETGID", "KILL"],
                "security_opt": ["no-new-privileges:true"],
                "sysctls": {
                    "net.ipv6.conf.all.disable_ipv6": "1",
                    "net.ipv4.ip_forward": "0",
                    "net.ipv4.conf.all.arp_ignore": "1",
                },
                "dns": ["127.0.0.1"],
                "networks": {
                    "wan": {"gw_priority": WAN_GW_PRIORITY},
                    "egress": {"ipv4_address": str(topo.egress_gate)},
                    "runner": {"ipv4_address": str(topo.runner_gate)},
                },
                "ports": [f"{console_bind}:{profile.console_port}:{profile.console_port}"],
                "volumes": gate_mounts,
                "tmpfs": ["/run/gate"],
                "depends_on": {"audit-writer": {"condition": "service_healthy"}},
                "healthcheck": {
                    "test": ["CMD", "python", "-m", "proxy.gate", "health", "--socket", str(proxy_socket), "--rules-sha", rules_sha,
                             "--egress-addr", str(topo.egress_gate)],
                    "interval": "5s", "timeout": "3s", "retries": 6,
                },
                "restart": "no",
            },
            "audit-writer": {
                "image": gate_image,
                "command": [
                    "python", "-m", "audit.writer", "--engagement", engagement_id, "--manifest-digest", digest,
                    "--sink", "/data/stream.jsonl", "--socket-dir", str(SOCKET_DIR),
                ],
                "user": f"{uid}:{gid}",
                "network_mode": "none",
                "cap_drop": ["ALL"],
                "read_only": True,
                "volumes": [_bind(layout.audit, "/data", read_only=False), _bind(layout.run, SOCKET_DIR, read_only=False)],
                "healthcheck": {
                    "test": ["CMD", "python", "-c",
                             "import asyncio;from pathlib import Path;from audit.client import EventClient;"
                             f"asyncio.run(EventClient(Path('{SOCKET_DIR}/supervisor/audit.sock'),timeout_s=1).ping())"],
                    "interval": "5s", "timeout": "3s", "retries": 6,
                },
                "restart": "no",
            },
            "postgres": {
                "image": profile.postgres_image,
                "command": ["postgres", "-c", "listen_addresses=127.0.0.1", "-c", f"hba_file={PG_HBA_IN_IMAGE}"],
                "network_mode": "service:gate",
                "env_file": [str(layout.secrets / "postgres.env")],
                "environment": {"POSTGRES_INITDB_ARGS": "--auth-host=scram-sha-256 --auth-local=scram-sha-256"},
                "cap_drop": ["ALL"],
                "cap_add": ["CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID"],
                "security_opt": ["no-new-privileges:true"],
                "volumes": [
                    "pgdata:/var/lib/postgresql/data",
                    _bind(layout.config / PG_INIT_NAME, PG_INIT_IN_IMAGE),
                    _bind(layout.config / PG_HBA_NAME, PG_HBA_IN_IMAGE),
                ],
                "healthcheck": {"test": ["CMD", "pg_isready", "-h", "127.0.0.1", "-q"], "interval": "5s", "timeout": "3s", "retries": 12},
                "depends_on": {"gate": {"condition": "service_healthy"}},
                "restart": "no",
            },
            "artex": {
                "image": artex_image,
                "network_mode": "service:gate",
                "user": f"{profile.uid}:{profile.uid}",
                **artex_caps,
                "env_file": [str(layout.secrets / "artex.env")],
                "environment": {**{k: ca_target for k in profile.ca_env}, **env, **FORCED_ENV, "ARTEX_RUNNER_URL": topo.runner_url},
                "volumes": [
                    *(_bind(layout.bundles / bundle_sources[p], p) for p in profile.trust_bundles),
                    _bind(layout.data, DATA_IN_PANEL, read_only=False),
                ],
                "depends_on": {
                    "gate": {"condition": "service_healthy"},
                    "audit-writer": {"condition": "service_healthy"},
                    "postgres": {"condition": "service_healthy"},
                    "artex-runner": {"condition": "service_healthy"},
                },
                "restart": "no",
            },
            "broker": {
                "image": gate_image,
                "command": [
                    "python", "-m", "broker.service", "supervise",
                    "--plan", str(BROKER_PLAN_IN_BROKER), "--digest", digest,
                    "--socket", str(BROKER_SOCK_IN_BROKER), "--docker-socket", str(DOCKER_SOCK_IN_BROKER),
                    "--audit-socket", str(BROKER_AUDIT_SOCKET),
                ],
                "network_mode": "none",
                "cap_drop": ["ALL"],
                "security_opt": ["no-new-privileges:true"],
                "read_only": True,
                "volumes": [
                    _bind(docker_sock, DOCKER_SOCK_IN_BROKER, read_only=False),
                    _bind(layout.config, IN_GATE),
                    _bind(layout.run / "broker-sock", BROKER_RUN, read_only=False),
                    _bind(layout.run / "broker", SOCKET_DIR / "broker", read_only=False),
                ],
                "depends_on": {"audit-writer": {"condition": "service_healthy"}},
                "healthcheck": {
                    "test": ["CMD", "python", "-m", "broker.service", "health", "--socket", str(BROKER_SOCK_IN_BROKER),
                             "--audit-socket", str(BROKER_AUDIT_SOCKET)],
                    "interval": "5s", "timeout": "3s", "retries": 6,
                },
                "restart": "no",
            },
            "artex-runner": {
                "image": profile.runner_image,
                "networks": {"runner": {"ipv4_address": str(topo.runner)}},
                "env_file": [str(layout.secrets / "runner.env")],
                "environment": {
                    "DOCKER_SOCK": str(DOCKER_SOCK_IN_RUNNER),
                    "ARTEX_WORKER_IMAGE": profile.worker_image,
                    "ARTEX_EGRESS_PROXY_IMAGE": profile.egress_proxy_image,
                    "ARTEX_WORKSPACE_ROOT": str(TASKS_IN_RUNNER),
                    "ARTEX_HOST_WORKSPACE_ROOT": str(layout.tasks),
                    "ARTEX_AUDIT_ROOT": str(AUDIT_IN_RUNNER),
                    "ARTEX_HOST_AUDIT_ROOT": str(layout.egress_audit),
                    **RUNNER_ONLY_ENV,
                    **topo.runner_env(),
                },
                "cap_drop": ["ALL"],
                "cap_add": ["CHOWN"],
                "security_opt": ["no-new-privileges:true"],
                "volumes": [
                    _bind(broker_sock_host, DOCKER_SOCK_IN_RUNNER, read_only=False),
                    _bind(layout.tasks, TASKS_IN_RUNNER, read_only=False),
                    _bind(layout.egress_audit, AUDIT_IN_RUNNER, read_only=False),
                ],
                "depends_on": {
                    "gate": {"condition": "service_healthy"},
                    "broker": {"condition": "service_healthy"},
                },
                "healthcheck": {
                    "test": ["CMD-SHELL", f'curl -fsS -H "Authorization: Bearer $$ARTEX_RUNNER_TOKEN" http://127.0.0.1:{RUNNER_PORT}/v1/health'],
                    "interval": "5s", "timeout": "3s", "retries": 12,
                },
                "restart": "no",
            },
        },
        "networks": {"wan": topo.wan_network(), "egress": topo.egress_network(), "runner": topo.runner_network()},
        "volumes": {"pgdata": {}},
    }


def build_stack_spec(
    plan: ScopePlan,
    engagement_id: str,
    profile: ImageProfile,
    layout: Layout,
    *,
    artex_image: str,
    gate_image: str,
    bundle_sources: Mapping[str, str],
    console_bind: str = "127.0.0.1",
    upstream_ca: Path | None = None,
    uid: int = 1000,
    gid: int = 1000,
    plain_env: Mapping[str, str],
    docker_sock: Path = Path("/var/run/docker.sock"),
) -> StackSpec:
    from broker.plan import BrokerPlan

    rules = render_nft(plan, profile.console_port, topology_for(engagement_id))
    compose = render_compose(
        plan, engagement_id, profile, layout, artex_image=artex_image, gate_image=gate_image,
        bundle_sources=bundle_sources, console_bind=console_bind, upstream_ca=upstream_ca, uid=uid, gid=gid,
        rules_sha=hashlib.sha256(rules.encode()).hexdigest(), plain_env=plain_env, docker_sock=docker_sock,
    )
    return StackSpec(
        plan_json=plan.to_json(),
        compose_yaml=yaml.safe_dump(compose, sort_keys=False, default_flow_style=False),
        rules_nft=rules,
        deny_all_nft=render_deny_all(),
        ulogd_conf=render_ulogd_conf(),
        pg_init=render_pg_init(),
        pg_hba=render_pg_hba(),
        broker_plan_json=BrokerPlan.derive(plan, engagement_id, profile, layout).to_json(),
    )
