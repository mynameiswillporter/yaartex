"""BrokerPlan: the manifest-pinned containment contract the broker enforces for one engagement.

Like proxy.gate.load_plan, the broker refuses to start on a plan built from a different manifest than the run's. Every
value the create/network contract allow-lists against is derived from the same topology/profile/layout that
compose.spec.render_compose feeds the runner, so the broker and the stack can never disagree about what "ours" means.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from scope.model import Digest, parse_digest
from scope.plan import ScopePlan

if TYPE_CHECKING:
    from compose.image import ImageProfile
    from compose.spec import Layout

WIRE_VERSION = 1

# ARTEX's own container-naming contract (sandbox/docker.go: "artex-worker-"+taskID, ProxyName, mcpContainerName).
# A name outside these prefixes is not a container the runner creates, so the broker never acts on it by name.
NAME_PREFIXES = ("artex-worker-", "artex-egress-", "artex-mcp-")


class BrokerPlanError(ValueError):
    """The pinned plan cannot be used for this run. The broker stops here rather than open a weaker contract."""


@dataclass(frozen=True)
class BrokerPlan:
    manifest_digest: Digest
    engagement_id: str
    images: frozenset[str]            # the images the runner may create a container from (worker, egress; MCP when enabled)
    net_exact: frozenset[str]         # managed networks named in full (the egress net; the capture net when enabled)
    net_prefix: str                   # the per-task network prefix; a task net is this plus a non-empty task id
    bind_roots: tuple[str, ...]       # host dirs a Binds source must sit under (workspace, egress-audit; more when enabled)
    name_prefixes: tuple[str, ...]
    kvm: bool                         # whether a worker may be handed /dev/kvm

    def network_allowed(self, mode: str) -> bool:
        return mode in self.net_exact or (mode.startswith(self.net_prefix) and len(mode) > len(self.net_prefix))

    @staticmethod
    def derive(
        plan: ScopePlan, engagement_id: str, profile: ImageProfile, layout: Layout, *, kvm: bool = False,
    ) -> "BrokerPlan":
        """The one place the contract is computed, from the same inputs render_compose uses. compose.spec calls this and
        writes the result beside the other rendered files; nothing re-types these constants. compose is imported here, not
        at module load, so the broker image (which runs load_plan, never derive) need not carry the renderer."""
        from compose.topology import topology_for

        topo = topology_for(engagement_id)
        return BrokerPlan(
            manifest_digest=plan.manifest_digest,
            engagement_id=engagement_id,
            images=frozenset({profile.worker_image, profile.egress_proxy_image}),
            net_exact=frozenset({topo.egress_name}),
            net_prefix=topo.task_net_prefix,
            bind_roots=(str(layout.tasks), str(layout.egress_audit)),
            name_prefixes=NAME_PREFIXES,
            kvm=kvm,
        )

    def to_json(self) -> str:
        return json.dumps(
            {
                "version": WIRE_VERSION,
                "manifest_digest": self.manifest_digest,
                "engagement_id": self.engagement_id,
                "images": sorted(self.images),
                "net_exact": sorted(self.net_exact),
                "net_prefix": self.net_prefix,
                "bind_roots": list(self.bind_roots),
                "name_prefixes": list(self.name_prefixes),
                "kvm": self.kvm,
            },
            sort_keys=True,
            indent=2,
        ) + "\n"

    @classmethod
    def from_json(cls, text: str) -> "BrokerPlan":
        raw = json.loads(text)
        if raw.get("version") != WIRE_VERSION:
            raise BrokerPlanError(f"unsupported broker-plan version: {raw.get('version')!r}")
        return cls(
            manifest_digest=parse_digest(raw["manifest_digest"]),
            engagement_id=str(raw["engagement_id"]),
            images=frozenset(raw["images"]),
            net_exact=frozenset(raw["net_exact"]),
            net_prefix=str(raw["net_prefix"]),
            bind_roots=tuple(raw["bind_roots"]),
            name_prefixes=tuple(raw["name_prefixes"]),
            kvm=bool(raw["kvm"]),
        )


def load_plan(path: Path, expected_digest: str) -> BrokerPlan:
    """The broker refuses to start on a plan from a different manifest than the run's (mirror proxy.gate.load_plan)."""
    plan = BrokerPlan.from_json(path.read_text())
    if plan.manifest_digest != expected_digest:
        raise BrokerPlanError(f"broker plan is for {plan.manifest_digest}, run is {expected_digest}")
    return plan
