"""The only code that turns a client-supplied ref into the daemon's immutable id. Everything it returns is read from
the REAL daemon socket, so the broker always acts by a value it verified, never by the name the runner sent (the TOCTOU
fix). Each call is one-shot HTTP/1.0 with Connection: close, so the reply is framed by EOF and never chunked; the body
is read whole and parsed as JSON.

A resolve that cannot prove ownership fails closed: a foreign or missing managed-by label, an unreadable reply, or an
unreachable daemon all become a Refuse, never a container the broker will act on. A 404 is the one non-refusal error:
it is a typed not-found so honest cleanup of an already-absent container still returns 404 to the runner.
"""
from __future__ import annotations

import asyncio
import json
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote

from broker.contract import (
    COMPONENT_LABEL, COMPONENT_PROXY, MANAGED_BY_LABEL, MANAGED_BY_VALUE, Facts, Refuse, RuleId, facts_from_inspect,
)
from broker.policy import ContainerId, NetworkId

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_ABSENT = 404


@dataclass(frozen=True)
class Resolver:
    """Implements policy.Resolver against the real daemon at `docker_socket`."""
    docker_socket: Path
    timeout_s: float = 5.0

    async def owned_container(self, ref: str) -> ContainerId | Refuse:
        return await self._owned_container(ref)

    async def owned_proxy(self, ref: str) -> ContainerId | Refuse:
        """A container whose runner-set labels are managed-by=artex-runner AND component=egress-proxy. Honest connect
        attaches only the proxy to the shared egress net, so requiring these labels raises the bar on the connect path.
        It is not a hard guarantee: the runner sets component in the create body, so a compromised runner can forge it on
        a worker. T1's gate redirect, not this check, is what scopes egress off the shared net (see policy.connect_network)."""
        return await self._owned_container(ref, component=COMPONENT_PROXY)

    async def _owned_container(self, ref: str, *, component: str | None = None) -> ContainerId | Refuse:
        status, body = await self._get(f"/containers/{quote(ref, safe='')}/json")
        if status == _ABSENT:
            return Refuse(RuleId("target.absent"), 404, ref)
        if status != 200:
            return Refuse(RuleId("resolve.inspect"), 403, f"inspect {status}")
        data = _json(body)
        if data is None:
            return Refuse(RuleId("resolve.body"), 403, ref)
        config = data.get("Config") if isinstance(data.get("Config"), dict) else {}
        labels = config.get("Labels") if isinstance(config.get("Labels"), dict) else {}
        if labels.get(MANAGED_BY_LABEL) != MANAGED_BY_VALUE:
            return Refuse(RuleId("owner.foreign"), 403, ref)
        if component is not None and labels.get(COMPONENT_LABEL) != component:
            return Refuse(RuleId("owner.component"), 403, ref)
        cid = data.get("Id")
        if not isinstance(cid, str) or not _HEX64.match(cid):
            return Refuse(RuleId("resolve.id"), 403, ref)
        return ContainerId(cid)

    async def owned_network(self, ref: str) -> NetworkId | Refuse:
        """The daemon's immutable id for a network that carries artex.managed_by=artex-runner. The shared egress net is
        compose-created with artex-v1.* labels, never the runner's managed-by label, so it is not a legal delete target;
        only the per-task nets the runner itself created and labelled are. The id closes the delete-by-name TOCTOU."""
        status, body = await self._get(f"/networks/{quote(ref, safe='')}")
        if status == _ABSENT:
            return Refuse(RuleId("target.absent"), 404, ref)
        if status != 200:
            return Refuse(RuleId("resolve.inspect"), 403, f"inspect {status}")
        data = _json(body)
        if data is None:
            return Refuse(RuleId("resolve.body"), 403, ref)
        labels = data.get("Labels") if isinstance(data.get("Labels"), dict) else {}
        if labels.get(MANAGED_BY_LABEL) != MANAGED_BY_VALUE:
            return Refuse(RuleId("owner.foreign"), 403, ref)
        nid = data.get("Id")
        if not isinstance(nid, str) or not _HEX64.match(nid):
            return Refuse(RuleId("resolve.id"), 403, ref)
        return NetworkId(nid)

    async def inspect_facts(self, cid: ContainerId) -> Facts | Refuse:
        status, body = await self._get(f"/containers/{quote(cid, safe='')}/json")
        if status == _ABSENT:
            return Refuse(RuleId("target.absent"), 404, cid)
        if status != 200:
            return Refuse(RuleId("resolve.inspect"), 502, f"inspect {status}")
        data = _json(body)
        if data is None:
            return Refuse(RuleId("start.body"), 502, "inspect is not JSON")
        return facts_from_inspect(data)

    async def exec_container(self, exec_id: str) -> ContainerId | Refuse:
        status, body = await self._get(f"/exec/{quote(exec_id, safe='')}/json")
        if status == _ABSENT:
            return Refuse(RuleId("target.absent"), 404, exec_id)
        if status != 200:
            return Refuse(RuleId("resolve.exec"), 403, f"exec inspect {status}")
        data = _json(body)
        if data is None:
            return Refuse(RuleId("resolve.body"), 403, exec_id)
        container = data.get("ContainerID")
        if not isinstance(container, str) or not container:
            return Refuse(RuleId("resolve.exec"), 403, exec_id)
        return await self.owned_container(container)

    async def _get(self, path: str) -> tuple[int | None, bytes]:
        """One GET on a fresh connection to the real daemon. Returns (status, body); status None means the daemon could
        not be reached or the reply had no status line, which every caller turns into a fail-closed Refuse."""
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_unix_connection(str(self.docker_socket)), self.timeout_s)
        except (OSError, asyncio.TimeoutError):
            return None, b""
        try:
            writer.write(f"GET {path} HTTP/1.0\r\nHost: docker\r\nConnection: close\r\n\r\n".encode("latin-1"))
            await writer.drain()
            raw = await asyncio.wait_for(reader.read(), self.timeout_s)
        except (OSError, asyncio.TimeoutError):
            return None, b""
        finally:
            writer.close()
        head, _, body = raw.partition(b"\r\n\r\n")
        first = head.split(b"\r\n", 1)[0].split(b" ")
        if len(first) < 2 or not first[1].isdigit():
            return None, body
        return int(first[1]), body


def _json(body: bytes) -> dict | None:
    try:
        obj = json.loads(body)
    except ValueError:
        return None
    return obj if isinstance(obj, dict) else None
