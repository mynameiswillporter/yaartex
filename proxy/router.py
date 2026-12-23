"""The gate's job as the egress network's router: hold the network's gateway address. Docker gives the bridge no address
of its own (inhibit_ipv4), and interface names swap across restarts, so the interface is found by its subnet."""
from __future__ import annotations

import json
import subprocess
from ipaddress import IPv4Address, IPv4Network
from typing import Callable

Run = Callable[..., subprocess.CompletedProcess]


class RouterError(RuntimeError):
    pass


def interface_on(addr_json: str, subnet: IPv4Network) -> tuple[str, frozenset[IPv4Address]]:
    """The one interface with an address in `subnet`, and every address it holds there. Input is `ip -j -4 addr show`."""
    found: dict[str, set[IPv4Address]] = {}
    for link in json.loads(addr_json):
        for info in link.get("addr_info", ()):
            if info.get("family") == "inet" and (ip := IPv4Address(info["local"])) in subnet:
                found.setdefault(link["ifname"], set()).add(ip)
    if len(found) != 1:
        raise RouterError(f"want exactly one interface in {subnet}, found {sorted(found) or 'none'}")
    name, ips = next(iter(found.items()))
    return name, frozenset(ips)


def claim(router: IPv4Address, subnet: IPv4Network, run: Run = subprocess.run) -> str:
    """Hold `router` on the interface in `subnet`. Safe to repeat: an address already held is left alone. Returns the interface."""
    shown = run(["ip", "-j", "-4", "addr", "show"], check=True, capture_output=True, text=True).stdout
    name, held = interface_on(shown, subnet)
    if router not in held:
        run(["ip", "addr", "add", f"{router}/{subnet.prefixlen}", "dev", name], check=True, capture_output=True, text=True)
    return name
