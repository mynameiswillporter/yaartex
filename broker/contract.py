"""The containment contract: pure, socket-free checks over Docker request bodies and daemon inspect output.

The create/exec/network body schemas are allow-lists, not deny-lists. A key the honest runner never sends is refused,
not ignored, so a field this code has never seen cannot slip a setting past the contract. Go's json decoder matches
keys case-insensitively, so `"privileged"` and `"capadd"` reach the daemon as the real thing; an exact-case allow-list
refuses them rather than miss them. Duplicate keys are refused for the same reason: two readers could disagree on which
wins.

check_facts is the whole containment contract, written once as a pure function over Facts. It runs at create (Facts from
the create body) and at start (Facts from the daemon's inspect), so the two points cannot drift: only the extractor
differs.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Mapping, NewType

from broker.plan import BrokerPlan

RuleId = NewType("RuleId", str)

MANAGED_BY_LABEL = "artex.managed_by"
MANAGED_BY_VALUE = "artex-runner"
COMPONENT_LABEL = "artex.component"
COMPONENT_PROXY = "egress-proxy"
WORKER_USER = "10001:10001"
NO_NEW_PRIVILEGES = "no-new-privileges:true"
KVM_DEVICE = "/dev/kvm"

_HEX64 = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class Refuse:
    """A fail-closed verdict naming the rule it broke. status and detail shape the HTTP reply; detail is a field path or
    value fragment, never a secret."""
    rule: RuleId
    status: int = 403
    detail: str = ""


@dataclass(frozen=True)
class Facts:
    """The tier-1 containment facts about a container, whether read from a create body or from the daemon's inspect."""
    image: str | None
    user: str | None
    cap_drop: frozenset[str]
    cap_add: frozenset[str]
    privileged: bool
    readonly_rootfs: bool
    security_opt: frozenset[str]
    network_mode: str | None
    binds: tuple[tuple[str, str, str], ...]
    devices: tuple[str, ...]
    group_add: tuple[str, ...]
    has_structured_mounts: bool
    has_sysctls: bool


# Allow-listed keys, in canonical case. A create body (worker/egress, and the MCP seam) carries exactly these; anything
# else is refused. The guarded keys Privileged/CapAdd/Sysctls/Mounts are listed so a hostile value is caught by
# check_facts and attributed, not refused as an unknown field.
_CREATE_TOP = frozenset({"Image", "User", "WorkingDir", "Env", "Labels", "HostConfig", "Cmd", "Entrypoint"})
_CREATE_HOSTCONFIG = frozenset({
    "ReadonlyRootfs", "CapDrop", "SecurityOpt", "PidsLimit", "Memory", "MemorySwap", "NanoCpus", "Tmpfs", "Binds",
    "NetworkMode", "ExtraHosts", "Devices", "GroupAdd", "Dns", "Init",
    "Privileged", "CapAdd", "Sysctls", "Mounts",
})
_EXEC_KEYS = frozenset({
    "AttachStdout", "AttachStderr", "AttachStdin", "Tty", "User", "WorkingDir", "Env", "Cmd", "Privileged",
})
_NETWORK_KEYS = frozenset({"Name", "CheckDuplicate", "Driver", "Internal", "Labels", "Options"})
_CONNECT_KEYS = frozenset({"Container"})
# A Devices[] entry the honest runner sends carries exactly these (sandbox/docker.go workerKVMSpec). Any other key, or a
# case-variant of one, is refused: _device_paths reads PathOnHost alone, so an un-inspected sibling field must not reach
# the daemon, which folds case and would honour it.
_DEVICE_KEYS = frozenset({"PathOnHost", "PathInContainer", "CgroupPermissions"})


class _Duplicate(ValueError):
    pass


def _no_dups(pairs: list[tuple[str, object]]) -> dict:
    """object_pairs_hook, so it runs on every object at every depth. Keys that collide under casefold are refused, not
    just byte-identical ones: Go's json decoder folds case and keeps the last value, so a `pathonhost` beside a
    `PathOnHost` would reach the daemon as the attacker's value while this contract read the honest one."""
    seen: set[str] = set()
    result: dict[str, object] = {}
    for key, value in pairs:
        folded = key.casefold()
        if folded in seen:
            raise _Duplicate(key)
        seen.add(folded)
        result[key] = value  # keep the original case: the allow-list and check_facts read exact-case keys
    return result


def _parse(raw: bytes, rule_prefix: str) -> dict | Refuse:
    try:
        obj = json.loads(raw, object_pairs_hook=_no_dups)
    except _Duplicate as exc:
        return Refuse(RuleId(f"{rule_prefix}.duplicate_key"), 400, str(exc))
    except ValueError as exc:
        return Refuse(RuleId(f"{rule_prefix}.body"), 400, str(exc)[:120])
    if not isinstance(obj, dict):
        return Refuse(RuleId(f"{rule_prefix}.body"), 400, "body is not a JSON object")
    return obj


def _unknown(obj: Mapping[str, object], allowed: frozenset[str], rule_prefix: str, where: str = "") -> Refuse | None:
    for key in obj:
        if key not in allowed:
            return Refuse(RuleId(f"{rule_prefix}.unknown_field"), 403, f"{where}{key}")
    return None


def _as_str_list(value: object) -> list[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _parse_binds(value: object) -> tuple[tuple[str, str, str], ...]:
    binds: list[tuple[str, str, str]] = []
    for item in value if isinstance(value, list) else ():
        if not isinstance(item, str):
            binds.append(("", "", ""))  # a non-string bind is not a valid host path and check_facts refuses it
            continue
        parts = item.split(":")
        src = parts[0] if parts else ""
        dst = parts[1] if len(parts) > 1 else ""
        mode = parts[2] if len(parts) > 2 else ""
        binds.append((src, dst, mode))
    return tuple(binds)


def _device_paths(value: object) -> tuple[str, ...]:
    paths: list[str] = []
    for item in value if isinstance(value, list) else ():
        if isinstance(item, dict):
            paths.append(str(item.get("PathOnHost", "")))
        else:
            paths.append("")
    return tuple(paths)


def facts_from_create_body(raw: bytes) -> Facts | Refuse:
    """Validate the create body against the strict schema, then read the tier-1 facts from it. The returned Facts, not
    the bytes, is what check_facts judges; the bytes are forwarded verbatim only if the whole contract passes."""
    obj = _parse(raw, "create")
    if isinstance(obj, Refuse):
        return obj
    if (bad := _unknown(obj, _CREATE_TOP, "create")) is not None:
        return bad
    host = obj.get("HostConfig", {})
    if not isinstance(host, dict):
        return Refuse(RuleId("create.body"), 400, "HostConfig is not an object")
    if (bad := _unknown(host, _CREATE_HOSTCONFIG, "create", "HostConfig/")) is not None:
        return bad
    if (bad := _check_devices(host.get("Devices"))) is not None:
        return bad
    return _facts(obj, host)


def _check_devices(value: object) -> Refuse | None:
    """Each Devices[] entry is an object with keys drawn only from _DEVICE_KEYS. _device_paths inspects PathOnHost and
    nothing else, so a sibling key the contract never read must not slip through to the case-folding daemon."""
    for item in value if isinstance(value, list) else ():
        if not isinstance(item, dict):
            return Refuse(RuleId("create.devices"), 403, "device entry is not an object")
        if (bad := _unknown(item, _DEVICE_KEYS, "create", "HostConfig/Devices/")) is not None:
            return bad
    return None


def _facts(obj: Mapping[str, object], host: Mapping[str, object]) -> Facts:
    return Facts(
        image=obj.get("Image") if isinstance(obj.get("Image"), str) else None,
        user=obj.get("User") if isinstance(obj.get("User"), str) else None,
        cap_drop=frozenset(_as_str_list(host.get("CapDrop", []))),
        cap_add=frozenset(_as_str_list(host.get("CapAdd", []))),
        privileged=bool(host.get("Privileged", False)),
        readonly_rootfs=bool(host.get("ReadonlyRootfs", False)),
        security_opt=frozenset(_as_str_list(host.get("SecurityOpt", []))),
        network_mode=host.get("NetworkMode") if isinstance(host.get("NetworkMode"), str) else None,
        binds=_parse_binds(host.get("Binds", [])),
        devices=_device_paths(host.get("Devices", [])),
        group_add=tuple(_as_str_list(host.get("GroupAdd", []))),
        has_structured_mounts=bool(host.get("Mounts")),
        has_sysctls=bool(host.get("Sysctls")),
    )


def facts_from_inspect(inspect: Mapping[str, object]) -> Facts | Refuse:
    """The same tier-1 facts read from GET /containers/{id}/json, so start-time judges the daemon's truth with the same
    contract the create body went through. The daemon emits many more keys than the contract names, so inspect is not
    schema-checked; only the facts are read, with the daemon's defaults normalized here."""
    if not isinstance(inspect, dict):
        return Refuse(RuleId("start.body"), 502, "inspect is not an object")
    config = inspect.get("Config", {})
    host = inspect.get("HostConfig", {})
    if not isinstance(config, dict) or not isinstance(host, dict):
        return Refuse(RuleId("start.body"), 502, "inspect lacks Config/HostConfig")
    return _facts(config, host)


def check_facts(f: Facts, plan: BrokerPlan) -> Refuse | None:
    """THE containment contract. Pure. Returns the first rule the container breaks, or None when it is inside the
    contract. Pure-safety fields must equal the one value the honest runner always already sends; functional fields
    must match the pinned plan."""
    if f.image not in plan.images:
        return Refuse(RuleId("create.image"), 403, str(f.image))
    if f.user != WORKER_USER:
        return Refuse(RuleId("create.user"), 403, str(f.user))
    if f.cap_drop != frozenset({"ALL"}):
        return Refuse(RuleId("create.cap_drop"), 403, sorted(f.cap_drop).__repr__())
    if f.cap_add:
        return Refuse(RuleId("create.cap_add"), 403, sorted(f.cap_add).__repr__())
    if f.privileged:
        return Refuse(RuleId("create.privileged"), 403, "true")
    if not f.readonly_rootfs:
        return Refuse(RuleId("create.readonly_rootfs"), 403, "false")
    if f.security_opt != frozenset({NO_NEW_PRIVILEGES}):
        return Refuse(RuleId("create.security_opt"), 403, sorted(f.security_opt).__repr__())
    if f.network_mode is None or not plan.network_allowed(f.network_mode):
        return Refuse(RuleId("create.network_mode"), 403, str(f.network_mode))
    if f.network_mode in plan.net_exact:
        # F1b: a shared net (the egress net, the capture net when present) is join-only, never a create-time NetworkMode.
        # Honest ARTEX creates both worker and proxy on the per-task net (sandbox/docker.go netName = TaskNetPrefix+taskID,
        # docker.go:1880/1765) and joins the shared net afterward via POST /networks/{name}/connect (docker.go:1791). Only a
        # per-task net is a legal create-time NetworkMode, so refuse a create that places a container directly on a shared net.
        return Refuse(RuleId("create.network_shared"), 403, str(f.network_mode))
    if f.has_structured_mounts:
        return Refuse(RuleId("create.mounts"), 403, "structured Mounts are refused")
    if f.has_sysctls:
        return Refuse(RuleId("create.sysctls"), 403, "Sysctls are refused")
    for src, _dst, mode in f.binds:
        if not _bind_source_allowed(src, plan):
            return Refuse(RuleId("create.binds"), 403, src)
        if mode and any(opt not in ("ro", "rw") for opt in mode.split(",")):
            return Refuse(RuleId("create.binds"), 403, f"{src}:{mode}")
    if not plan.kvm and (f.devices or f.group_add):
        return Refuse(RuleId("create.devices"), 403, "device or group passthrough is disabled")
    if any(d != KVM_DEVICE for d in f.devices):
        return Refuse(RuleId("create.devices"), 403, ",".join(f.devices))
    return None


def _bind_source_allowed(src: str, plan: BrokerPlan) -> bool:
    if not src.startswith("/") or ".." in src.split("/"):
        return False
    norm = src.rstrip("/")
    for root in plan.bind_roots:
        r = root.rstrip("/")
        if norm == r or norm.startswith(r + "/"):
            return True
    return False


def check_network_body(raw: bytes, plan: BrokerPlan) -> Refuse | None:
    """POST /networks/create. The runner may only create the task networks it owns, on the bridge driver, labelled as
    ours. A network outside the pinned names, or any other driver, is refused."""
    obj = _parse(raw, "network")
    if isinstance(obj, Refuse):
        return obj
    if (bad := _unknown(obj, _NETWORK_KEYS, "network")) is not None:
        return bad
    name = obj.get("Name")
    if not isinstance(name, str) or not plan.network_allowed(name):
        return Refuse(RuleId("network.name"), 403, str(name))
    if obj.get("Driver", "bridge") != "bridge":
        return Refuse(RuleId("network.driver"), 403, str(obj.get("Driver")))
    labels = obj.get("Labels", {})
    if not isinstance(labels, dict) or labels.get(MANAGED_BY_LABEL) != MANAGED_BY_VALUE:
        return Refuse(RuleId("network.labels"), 403, "missing artex.managed_by=artex-runner")
    return None


def check_connect_body(raw: bytes) -> str | Refuse:
    """POST /networks/{name}/connect. The honest runner attaches a container it just created, by the daemon's immutable
    id, with a body of exactly {"Container": <id>} (sandbox/docker.go connectNetwork). An EndpointConfig (a DNS alias, a
    static address) is refused: honest traffic never sends one, and one would let the runner plant an alias on the shared
    egress net. The id, not a name, closes the connect TOCTOU, since the policy cannot rewrite a body to the resolved id."""
    obj = _parse(raw, "network")
    if isinstance(obj, Refuse):
        return obj
    if (bad := _unknown(obj, _CONNECT_KEYS, "network", "connect/")) is not None:
        return bad
    container = obj.get("Container")
    if not isinstance(container, str) or not _HEX64.match(container):
        return Refuse(RuleId("network.connect"), 403, "Container must be a 64-hex container id")
    return container


def check_exec_body(raw: bytes) -> Refuse | None:
    """POST /containers/{id}/exec. The runner's exec is read-only: no stdin, no tty, the worker uid, never privileged."""
    obj = _parse(raw, "exec")
    if isinstance(obj, Refuse):
        return obj
    if (bad := _unknown(obj, _EXEC_KEYS, "exec")) is not None:
        return bad
    if bool(obj.get("AttachStdin", False)):
        return Refuse(RuleId("exec.attach_stdin"), 403, "AttachStdin is refused")
    if bool(obj.get("Tty", False)):
        return Refuse(RuleId("exec.tty"), 403, "Tty is refused")
    if obj.get("User") != WORKER_USER:
        return Refuse(RuleId("exec.user"), 403, str(obj.get("User")))
    if bool(obj.get("Privileged", False)):
        return Refuse(RuleId("exec.privileged"), 403, "true")
    return None
