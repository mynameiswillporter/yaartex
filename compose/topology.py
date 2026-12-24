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
        return (self.wan, self.egress, self.runner_net)

    @property
    def runner_url(self) -> str:
        return f"http://{self.runner}:{RUNNER_PORT}"

    def runner_env(self) -> dict[str, str]:
        """An empty capture upstream keeps traffic capture off, which would otherwise need the panel on a capture network
        of its own."""
        return {
            "ARTEX_EGRESS_NET": self.egress_name,
            "ARTEX_TASK_NET_PREFIX": self.task_net_prefix,
            "ARTEX_TASK_DNS": str(self.router),
            "ARTEX_CAPTURE_UPSTREAM": "",
        }

    @property
    def fence_rules(self) -> tuple[tuple[str, tuple[str, ...]], ...]:
        """The backstop for a task proxy that gained NET_ADMIN and addresses host-side frames past the gate. Each entry is
        the binary that installs the rule and the rule itself. FORWARD closes frames routed through the daemon host; INPUT
        closes frames addressed to the daemon host's own stack, whose chain policy is ACCEPT. Both run under iptables and
        ip6tables because the egress bridge carries v6 with forwarding on. `! -o` spares frames bridged within the egress
        network, which pass FORWARD on a host with br_netfilter loaded; INPUT is terminal delivery and takes no `-o`."""
        tag = ("-m", "comment", "--comment", f"artex-{self.engagement_id}", "-j", "DROP")
        forward = ("DOCKER-USER", "-i", self.bridge, "!", "-o", self.bridge, *tag)
        inbound = ("INPUT", "-i", self.bridge, *tag)
        return tuple((binary, rule) for binary in ("iptables", "ip6tables") for rule in (forward, inbound))

    def egress_network(self) -> dict:
        """Pre-created by compose, so the runner finds it and reuses it as it is (sandbox/docker.go ensureNetwork returns
        at once for an existing network that is not internal, whatever its labels and options). Not internal: an
        internal network gives the proxy no default route."""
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
