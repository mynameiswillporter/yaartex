"""provision / run / stop / teardown / status. Each step reads current state and does only the difference, so a rerun
after any crash reaches the same end state."""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shutil
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Address
from pathlib import Path
from typing import Callable, Mapping

import yaml

from audit.client import AuditUnavailable, EventClient
from compose import image as image_mod, pki, secrets as secrets_mod
from compose.effects import Docker, HostFence, Resolver, write_atomic
from compose.spec import Layout, StackSpec, build_stack_spec
from compose.topology import Topology, topology_for
from manifest.load import Manifest, load, unenforced_limits
from scope.compile import compile_plan, denied_hosts, required_hosts, unscoped_target_space
from scope.model import Hostname, parse_digest
from scope.plan import PinTable
from stream.events import read_events

REPO_ROOT = Path(__file__).resolve().parent.parent
GATE_SOURCES = ("scope", "audit", "proxy", "stream", "broker")
SERVICES_UP = ["gate", "audit-writer", "postgres", "broker", "artex-runner"]


class ProvisionError(Exception):
    pass


@dataclass(frozen=True)
class HostConfig:
    home: Path
    image_repo: str | None = None
    console_bind: str = "127.0.0.1"
    upstream_ca: Path | None = None
    profile_dirs: tuple[Path, ...] = ()
    docker_sock: Path = Path("/var/run/docker.sock")

    @classmethod
    def from_env(cls, env: Mapping[str, str] = os.environ, **overrides) -> "HostConfig":
        home = Path(overrides.pop("home", None) or env.get("ARTEX_HOME") or Path.home() / ".artex")
        extra = tuple(Path(p) for p in env.get("ARTEX_PROFILES", "").split(":") if p)
        docker_host = env.get("DOCKER_HOST", "")
        sock = docker_host.removeprefix("unix://") if docker_host.startswith("unix://") else None
        return cls(
            home=home, profile_dirs=(*extra, home / "profiles", image_mod.PROFILE_DIR),
            **({"docker_sock": Path(sock)} if sock else {}), **overrides,
        )


@dataclass(frozen=True)
class Engagement:
    id: str
    layout: Layout
    manifest_digest: str
    spec_hash: str

    @classmethod
    def open(cls, host: HostConfig, engagement_id: str) -> "Engagement":
        layout = Layout(host.home / engagement_id)
        state = layout.root / "state.json"
        if not state.exists():
            raise ProvisionError(f"engagement {engagement_id!r} is not provisioned under {host.home}")
        raw = json.loads(state.read_text())
        return cls(engagement_id, layout, raw["manifest_digest"], raw.get("spec_hash") or "")

    @property
    def compose_file(self) -> Path:
        return self.layout.root / "compose.yml"


@dataclass(frozen=True)
class ProvisionResult:
    engagement: Engagement
    changed: bool
    notes: tuple[str, ...]


def gate_source_hash(root: Path = REPO_ROOT) -> str:
    h = hashlib.sha256()
    files = [root / "compose/gate/Dockerfile"] + [p for d in GATE_SOURCES for p in sorted((root / d).rglob("*.py"))]
    for path in files:
        h.update(str(path.relative_to(root)).encode() + b"\0" + path.read_bytes() + b"\0")
    return h.hexdigest()[:16]


def ensure_gate_image(docker: Docker, root: Path = REPO_ROOT) -> str:
    tag = f"artex-gate:{gate_source_hash(root)}"
    return docker.image_id(tag) or docker.build(tag, root, root / "compose/gate/Dockerfile")


def provision(
    manifest_path: Path,
    host: HostConfig,
    supplied_secrets: Mapping[str, str],
    docker: Docker,
    fence: HostFence,
    resolver: Resolver | None = None,
    now: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    wait_s: float = 120.0,
    sleep: Callable[[float], None] = time.sleep,
) -> ProvisionResult:
    m = load(manifest_path)
    if now() > m.time_box[1]:
        raise ProvisionError(f"the time box ended {m.time_box[1].isoformat()}; a finished window is not provisioned")
    layout = Layout(host.home / m.engagement_id)
    prior = _read_state(layout)
    if prior and prior["manifest_digest"] != m.digest:
        raise ProvisionError(
            f"engagement {m.engagement_id} is provisioned from manifest {prior['manifest_digest']}, got {m.digest}\n"
            f"a fresh instance per manifest: `artex teardown {m.engagement_id}` first."
        )
    topo = topology_for(m.engagement_id)
    for d in (layout.root, layout.config, layout.run / "proxy", layout.run / "adapter", layout.run / "supervisor",
              layout.run / "broker", layout.run / "broker-sock", layout.audit,
              layout.bundles, layout.tasks, layout.egress_audit):
        d.mkdir(parents=True, exist_ok=True)
    layout.root.chmod(0o700)

    try:
        digest = parse_digest(m.image)
    except ValueError as exc:
        raise ProvisionError(f"plumbing.artex_image: {exc}") from exc
    ref = f"{host.image_repo}@{digest}" if host.image_repo else digest
    if docker.image_id(ref) is None:
        raise ProvisionError(f"image {ref} is not present locally; pull it by digest first")
    profile = image_mod.profile_for(digest, list(host.profile_dirs))

    _bind_manifest(layout, m.digest, prior)
    pins = _ensure_pins(layout, m, resolver or Resolver())
    plan = compile_plan(m, pins, reserved=topo.reserved)
    values = secrets_mod.ensure(layout.secrets, profile, supplied_secrets)
    plain_env = {"llm_url": m.llm_url, "engagement_id": m.engagement_id}
    secrets_mod.write_env_files(layout.secrets, profile, {**values, **plain_env})

    ca = pki.ensure_ca(layout.root / "ca", sorted(plan.app), m.time_box[1], now())
    for name in plan.app:
        pki.ensure_leaf(ca, name, layout.leaf, m.time_box[1], now())
    bundle_sources = {}
    for path in profile.trust_bundles:
        extended = pki.extend_bundle(docker.copy_from_image(ref, path), ca.cert.read_bytes())
        name = hashlib.sha256(extended).hexdigest()[:16] + ".pem"
        write_atomic(layout.bundles / name, extended.decode())
        bundle_sources[path] = name

    uid, gid = (0, 0) if docker.rootless() else (os.getuid(), os.getgid())
    spec = build_stack_spec(
        plan, m.engagement_id, profile, layout, artex_image=ref, gate_image=ensure_gate_image(docker),
        bundle_sources=bundle_sources, console_bind=host.console_bind, upstream_ca=host.upstream_ca,
        uid=uid, gid=gid, plain_env=plain_env, docker_sock=host.docker_sock,
    )
    changed = _write_spec(layout, spec)
    write_atomic(layout.root / "manifest.yaml", manifest_path.read_text())
    for sub in ("proxy", "adapter", "supervisor", "broker", "broker-sock"):
        (layout.run / sub).chmod(0o755)
    eng = Engagement(m.engagement_id, layout, m.digest, spec.spec_hash)

    wide = unscoped_target_space(plan)
    notes = (
        (f"scope.network allows {', '.join(wide)} beyond the scope.app hosts: path_deny and method_deny apply only to the "
         f"pinned app hosts on their governed ports; the rest is allowed and logged at the network layer, not path or "
         f"method scoped",) if wide else ()
    )
    if limits := unenforced_limits(m):
        notes += (f"advisory only, NOT enforced by the containment layer: {', '.join(limits)}. Only "
                  f"plumbing.budgets.wall_clock_h and the end of engagement.time_box bound a run",)
    if prior and prior["spec_hash"] == spec.spec_hash and _services_healthy(docker, eng):
        fence.ensure(topo.fence_rules)
        return ProvisionResult(eng, False, notes)

    docker.up(eng.compose_file, ["gate"])
    fence.ensure(topo.fence_rules)
    docker.up(eng.compose_file, SERVICES_UP)
    docker.create(eng.compose_file, "artex")
    _wait_healthy(docker, eng, wait_s, sleep)
    write_atomic(layout.root / "state.json", json.dumps({
        "manifest_digest": m.digest, "spec_hash": spec.spec_hash, "phase": "provisioned",
        "provisioned_at": now().isoformat(),
    }, indent=2))
    write_atomic(layout.root / "provision.json", json.dumps({
        "engagement_id": m.engagement_id, "manifest_digest": m.digest, "image": digest, "spec_hash": spec.spec_hash,
        "pins": {h: sorted(map(str, ips)) for h, ips in sorted(pins.items())},
    }, indent=2))
    return ProvisionResult(eng, True, notes)


def _read_state(layout: Layout) -> dict | None:
    path = layout.root / "state.json"
    return json.loads(path.read_text()) if path.exists() else None


def _bind_manifest(layout: Layout, digest: str, prior: dict | None) -> None:
    """Record which manifest this engagement belongs to before the first file that depends on it exists. A crash anywhere
    after this point leaves the one-manifest guard in place; pins with no binding are refused, not trusted."""
    if prior is None:
        if (layout.root / "pins.json").exists():
            raise ProvisionError(
                f"{layout.root / 'pins.json'} exists with no manifest binding; `artex teardown` this engagement first"
            )
        write_atomic(layout.root / "state.json", json.dumps({"manifest_digest": digest, "spec_hash": None, "phase": "provisioning"}, indent=2))


def _ensure_pins(layout: Layout, m: Manifest, resolver: Resolver) -> PinTable:
    """Frozen once: a CDN or DNS change mid-engagement cannot move the target."""
    path = layout.root / "pins.json"
    if path.exists():
        raw = json.loads(path.read_text())
        return {Hostname(h): frozenset(map(IPv4Address, ips)) for h, ips in raw.items()}
    pins: dict[Hostname, frozenset] = {}
    for host in required_hosts(m):
        try:
            pins[host] = resolver.resolve(host)
        except LookupError as exc:
            raise ProvisionError(str(exc)) from exc
    for host in denied_hosts(m):
        try:
            pins.setdefault(host, resolver.resolve(host))
        except LookupError:
            pins.setdefault(host, frozenset())
    write_atomic(path, json.dumps({h: sorted(map(str, ips)) for h, ips in sorted(pins.items())}, indent=2))
    return pins


def _write_spec(layout: Layout, spec: StackSpec) -> bool:
    changed = False
    for name, text in spec.files.items():
        target = layout.root / name if name == "compose.yml" else layout.config / name
        changed |= write_atomic(target, text)
    return changed


def _services_healthy(docker: Docker, eng: Engagement) -> bool:
    return all(docker.status(eng.compose_file, s).health == "healthy" for s in SERVICES_UP)


def _wait_healthy(docker: Docker, eng: Engagement, wait_s: float, sleep: Callable[[float], None]) -> None:
    waited = 0.0
    while not _services_healthy(docker, eng):
        if waited >= wait_s:
            raise ProvisionError("the gate, the audit writer, Postgres or the runner did not become healthy; the ruleset is unverified")
        sleep(2)
        waited += 2


@dataclass(frozen=True)
class RunReport:
    run_id: str
    quiescence_reason: str
    events: int
    decisions: Mapping[str, int] = field(default_factory=dict)


def _halt(eng: Engagement, docker: Docker) -> None:
    """The gate replaces its ruleset with deny-all first, then ARTEX stops."""
    docker.kill(eng.compose_file, "gate", "SIGUSR1")
    docker.stop(eng.compose_file, "artex")


def _close_open_run(eng: Engagement, reason: str) -> None:
    client = EventClient(eng.layout.supervisor_socket)
    try:
        if asyncio.run(client.ping()).event.get("state") == "open":
            asyncio.run(client.close_run(reason))
    except AuditUnavailable:
        pass


def stop(eng: Engagement, docker: Docker) -> None:
    """Kill switch from another shell: halt, then close the run if one is open."""
    _halt(eng, docker)
    _close_open_run(eng, "operator_stop")


def run(
    eng: Engagement,
    docker: Docker,
    fence: HostFence,
    now: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    sleep: Callable[[float], None] = time.sleep,
    poll_s: float = 2.0,
) -> RunReport:
    layout = eng.layout
    state = _read_state(layout)
    if not state or state.get("phase") != "provisioned" or state["spec_hash"] != eng.spec_hash:
        raise ProvisionError("engagement is not provisioned in its current spec; run `artex provision` again")
    provision_json = json.loads((layout.root / "provision.json").read_text())
    m = load(layout.root / "manifest.yaml")
    if m.digest != eng.manifest_digest:
        raise ProvisionError("the stored manifest does not match the provisioned digest")
    if not _services_healthy(docker, eng):
        raise ProvisionError("the gate, the audit writer, Postgres or the runner is not healthy; refusing to start ARTEX. `artex provision` brings the stack back up.")
    fence.ensure(topology_for(eng.id).fence_rules)
    deadline = min(m.time_box[1], now() + timedelta(hours=m.wall_clock_h))
    client = EventClient(layout.supervisor_socket)
    try:
        start = asyncio.run(client.open_run(m.digest, provision_json["image"]))
    except AuditUnavailable as exc:
        raise ProvisionError(f"cannot open the run: {exc}") from exc
    docker.start(eng.compose_file, "artex")
    reason = ""
    try:
        while not reason:
            sleep(poll_s)
            if docker.status(eng.compose_file, "artex").state != "running":
                reason = "artex_exit"
            elif now() >= deadline:
                reason = "deadline"
            elif not _services_healthy(docker, eng):
                reason = "containment_unhealthy"
    except KeyboardInterrupt:
        reason = "operator_interrupt"
    if reason != "artex_exit":
        _halt(eng, docker)
    try:
        end = asyncio.run(client.close_run(reason)).event
    except AuditUnavailable as exc:
        raise ProvisionError(f"ARTEX stopped ({reason}) but the run could not be closed: {exc}") from exc
    return RunReport(str(start.event["run_id"]), reason, int(end["totals"]["events"]), _decision_counts(layout, str(start.event["run_id"])))


def _decision_counts(layout: Layout, run_id: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for e in read_events(layout.stream):
        if e["run_id"] == run_id and e["type"] == "scope.decision":
            counts[e["verdict"]] = counts.get(e["verdict"], 0) + 1
    return counts


@dataclass(frozen=True)
class StatusReport:
    phase: str
    services: Mapping[str, str]


def status(eng: Engagement, docker: Docker) -> StatusReport:
    state = _read_state(eng.layout) or {}
    services = {s: f"{(st := docker.status(eng.compose_file, s)).state}/{st.health}" for s in (*SERVICES_UP, "artex")}
    return StatusReport(state.get("phase", "unknown"), services)


def teardown(
    eng: Engagement, docker: Docker, fence: HostFence, evidence_dir: Path | None, accept_unclosed: bool = False,
) -> list[Path]:
    """Remove the stack and every local secret. The audit file is the only copy until off-host shipping exists, so it is
    copied and re-hashed after the stack is down, when the writer has flushed its last event; without a destination,
    teardown refuses. An open run is closed first (`torn_down`). One that cannot be closed refuses the teardown unless the
    operator accepts the gap, which is then written beside the evidence. Every step is safe to rerun."""
    if not eng.layout.root.exists():
        return []
    if evidence_dir is None:
        raise ProvisionError("the local audit file is the only copy: pass --evidence-dir to keep it")
    _close_open_run(eng, "torn_down")
    unclosed = _unclosed_runs(eng.layout.stream)
    if unclosed and not accept_unclosed:
        raise ProvisionError(
            f"run(s) {', '.join(unclosed)} have no run.end and the audit writer cannot close them; nothing was removed.\n"
            "Bring the stack up with `artex provision` and rerun, or pass --accept-unclosed to keep the gap on record."
        )
    topo = topology_for(eng.id)
    docker.remove_runner_made(topo.egress_name, topo.task_net_prefix)
    if eng.compose_file.exists():
        gate_image = yaml.safe_load(eng.compose_file.read_text())["services"]["gate"]["image"]
        docker.down(eng.compose_file)
        docker.force_remove(eng.layout.data, gate_image)
    fence.remove(topo.fence_rules)
    kept = _copy_evidence(eng, evidence_dir, unclosed)
    _remove_tree(eng.layout.root)
    return kept


def _unclosed_runs(stream: Path) -> list[str]:
    if not stream.exists():
        return []
    started: dict[str, None] = {}
    for line in stream.read_text(errors="replace").splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if event.get("type") == "run.start":
            started[event.get("run_id", "?")] = None
        elif event.get("type") == "run.end":
            started.pop(event.get("run_id", "?"), None)
    return list(started)


def _copy_evidence(eng: Engagement, evidence_dir: Path, unclosed: list[str]) -> list[Path]:
    """Copy into `<evidence>/<id>`, or `<id>.<digest>` when that directory already holds different evidence for the same
    id. A file that is already there and identical is kept as is; one that differs is never overwritten."""
    sources = [p for p in (eng.layout.stream, eng.layout.root / "provision.json") if p.exists()]
    dest = evidence_dir / eng.id
    if not _compatible(dest, sources):
        fingerprint = hashlib.sha256(b"".join(p.name.encode() + b"\0" + p.read_bytes() for p in sources)).hexdigest()[:12]
        dest = evidence_dir / f"{eng.id}.{fingerprint}"
    dest.mkdir(parents=True, exist_ok=True)
    kept = []
    for src in sources:
        target = dest / src.name
        if not target.exists():
            partial = dest / f".{src.name}.partial"
            shutil.copy2(src, partial)
            os.replace(partial, target)
        if _sha(src) != _sha(target):
            raise ProvisionError(f"evidence copy of {src.name} does not match; the local files were kept")
        kept.append(target)
    if unclosed:
        write_atomic(dest / "unclosed-runs.txt", "\n".join(unclosed) + "\n")
    return kept


def _compatible(dest: Path, sources: list[Path]) -> bool:
    return all(not (dest / src.name).exists() or _sha(dest / src.name) == _sha(src) for src in sources)


def _remove_tree(root: Path) -> None:
    failures: list[str] = []
    shutil.rmtree(root, onexc=lambda _fn, path, exc: failures.append(f"{path}: {exc}"))
    if failures or root.exists():
        raise ProvisionError(
            f"{root} was not fully removed; secrets and the CA key may remain:\n  " + "\n  ".join(failures[:10])
        )


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()
