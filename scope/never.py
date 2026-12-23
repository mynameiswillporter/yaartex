"""Addresses no scope entry may reach, whatever the manifest or DNS says. The plan carries them, the nft ruleset drops them
for every uid, and the proxy refuses to dial them, so one list guards three layers."""
from __future__ import annotations

from ipaddress import IPv4Address, IPv4Network
from typing import Iterable

# 172.17.0.1 is Docker's default bridge gateway, the host. The engagement's own egress gateway is engagement-specific and
# arrives as `reserved` in compile_plan and as `mgmt_gateway` in the nft render.
NEVER_NETS: tuple[IPv4Network, ...] = tuple(IPv4Network(n) for n in (
    "0.0.0.0/8",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "255.255.255.255/32",
    "172.17.0.1/32",
))


def containing(ip: IPv4Address, never: Iterable[IPv4Network]) -> IPv4Network | None:
    return next((n for n in never if ip in n), None)


def overlapping(net: IPv4Network, never: Iterable[IPv4Network]) -> IPv4Network | None:
    return next((n for n in never if net.overlaps(n)), None)
