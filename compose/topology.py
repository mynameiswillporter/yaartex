"""The engagement's three Docker networks and who holds which address on them. Pure: every address derives from the
engagement id, so a rerun renders the same bytes.

wan      the gate's way to the world. Docker NATs it through the host. The gate's default route leaves here.
egress   the network ARTEX's runner puts every task's egress proxy on (`ARTEX_EGRESS_NET`). The gate is its router: it
         claims the network's gateway address and takes in everything the proxies send.
runner   an internal network of the gate (the panel's namespace) and the runner. The panel reaches the runner here.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network

RUNNER_PORT = 8789
BRIDGE_NAME_KEY = "com.docker.network.bridge.name"
INHIBIT_IPV4_KEY = "com.docker.network.bridge.inhibit_ipv4"
WAN_GW_PRIORITY = 100


@dataclass(frozen=True)
class Topology:
    engagement_id: str
    wan: IPv4Network
    wan_gateway: IPv4Address
    egress_name: str
    egress: IPv4Network
    router: IPv4Address
    egress_gate: IPv4Address
    bridge: str
    runner_net: IPv4Network
    runner: IPv4Address
    runner_gate: IPv4Address
    task_net_prefix: str

    @property
    def reserved(self) -> tuple[IPv4Network, ...]:
        """Subnets no scope entry may reach: the gate's own legs and the runner's."""
        return (self.wan, self.egress, self.runner_net)

    @property
    def runner_url(self) -> str:
        return f"http://{self.runner}:{RUNNER_PORT}"

    def runner_env(self) -> dict[str, str]:
        """What stock ARTEX's runner reads to use this topology. An empty capture upstream keeps traffic capture off, which
        would otherwise need the panel on a capture network of its own."""
        return {
            "ARTEX_EGRESS_NET": self.egress_name,
            "ARTEX_TASK_NET_PREFIX": self.task_net_prefix,
            "ARTEX_TASK_DNS": str(self.router),
            "ARTEX_CAPTURE_UPSTREAM": "",
        }

    @property
    def fence_rule(self) -> tuple[str, ...]:
        """The host rule that stops anything entering the host's forwarding path from the egress bridge. Task proxies
        hold no capabilities, so this only matters for one that gained NET_ADMIN and could then route around the gate
        through the host. Traffic to the gate is bridged, not forwarded, so it never meets this rule."""
        return ("DOCKER-USER", "-i", self.bridge, "-m", "comment", "--comment", f"artex-{self.engagement_id}", "-j", "DROP")

    def egress_network(self) -> dict:
        """Pre-created by compose, so the runner finds it and reuses it as it is (sandbox/docker.go ensureNetwork returns
        at once for an existing network that is not internal, whatever its labels and options). Not internal: an
        internal network gives the proxy no default route. inhibit_ipv4 keeps the host off the bridge, so the gate's
        claimed gateway address is the only router there."""
        return {
            "name": self.egress_name,
            "driver": "bridge",
            "driver_opts": {INHIBIT_IPV4_KEY: "true", BRIDGE_NAME_KEY: self.bridge},
            "ipam": {"config": [{"subnet": str(self.egress), "gateway": str(self.router)}]},
            "labels": {"artex-v1.engagement": self.engagement_id, "artex-v1.role": "egress-net"},
        }

    def runner_network(self) -> dict:
        return {"internal": True, "ipam": {"config": [{"subnet": str(self.runner_net)}]}}

    def wan_network(self) -> dict:
        return {"ipam": {"config": [{"subnet": str(self.wan), "gateway": str(self.wan_gateway)}]}}


def topology_for(engagement_id: str) -> Topology:
    """A /24 per network from 10.200/16, 10.201/16 and 10.202/16, picked by a different byte of the id's digest each, so
    two engagements on one host collide on a network only when Docker refuses the overlap by name."""
    digest = hashlib.sha256(engagement_id.encode()).digest()
    wan = IPv4Network(f"10.200.{digest[0]}.0/24")
    egress = IPv4Network(f"10.201.{digest[1]}.0/24")
    runner_net = IPv4Network(f"10.202.{digest[2]}.0/24")
    return Topology(
        engagement_id=engagement_id,
        wan=wan,
        wan_gateway=wan.network_address + 1,
        egress_name=f"artex-{engagement_id}-egress",
        egress=egress,
        router=egress.network_address + 2,
        egress_gate=egress.network_address + 3,
        bridge=f"axeg{digest[:4].hex()}",
        runner_net=runner_net,
        runner=runner_net.network_address + 2,
        runner_gate=runner_net.network_address + 3,
        task_net_prefix=f"artex-{engagement_id}-task-",
    )
