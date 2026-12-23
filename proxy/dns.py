"""Pinned resolver. Answers only names the plan pins, with the pinned A records, and NXDOMAIN for everything else.

The nft ruleset redirects every port-53 flow here, so ARTEX can neither pick its own resolver nor tunnel through DNS.
"""
from __future__ import annotations

import asyncio
import struct

from audit.client import AuditUnavailable
from proxy.decisions import DecisionLog
from scope.model import Hostname, Verdict, parse_hostname
from scope.plan import ScopePlan

TYPE_A = 1
RCODE_OK, RCODE_FORMERR, RCODE_SERVFAIL, RCODE_NXDOMAIN = 0, 1, 2, 3
TTL = 60


def _name(packet: bytes, pos: int) -> tuple[str, int]:
    labels = []
    while True:
        n = packet[pos]
        if n == 0:
            return ".".join(labels), pos + 1
        if n & 0xC0:
            raise ValueError("compressed name in question")
        labels.append(packet[pos + 1 : pos + 1 + n].decode("ascii", "replace").lower())
        pos += 1 + n


def _reply(query_id: int, flags_in: int, question: bytes, rcode: int, answers: list[bytes]) -> bytes:
    flags = 0x8000 | (flags_in & 0x0100) | 0x0080 | rcode
    header = struct.pack("!6H", query_id, flags, 1 if question else 0, len(answers), 0, 0)
    return header + question + b"".join(answers)


async def answer(plan: ScopePlan, log: DecisionLog, packet: bytes) -> bytes | None:
    """One query in, one response out. Records the decision before the answer leaves."""
    try:
        qid, flags, qdcount = struct.unpack_from("!HHH", packet)
        if flags & 0x8000 or (flags >> 11) & 0xF or qdcount != 1:
            return _reply(qid, flags, b"", RCODE_FORMERR, [])
        qname, end = _name(packet, 12)
        qtype, _qclass = struct.unpack_from("!HH", packet, end)
        question = packet[12 : end + 4]
    except (struct.error, ValueError, IndexError):
        return None
    try:
        host: Hostname | None = parse_hostname(qname)
    except ValueError:
        host = None
    decision = plan.dns_verdict(host) if host else plan.dns_verdict(Hostname(qname[:253]))
    try:
        await log.record(decision)
    except AuditUnavailable:
        return _reply(qid, flags, question, RCODE_SERVFAIL, [])
    if decision.verdict is Verdict.BLOCK or host is None:
        return _reply(qid, flags, question, RCODE_NXDOMAIN, [])
    records = []
    if qtype == TYPE_A:
        for ip in sorted(plan.pins[host]):
            records.append(b"\xc0\x0c" + struct.pack("!HHIH", TYPE_A, 1, TTL, 4) + ip.packed)
    return _reply(qid, flags, question, RCODE_OK, records)


class _Udp(asyncio.DatagramProtocol):
    def __init__(self, plan: ScopePlan, log: DecisionLog) -> None:
        self.plan, self.log = plan, log
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr) -> None:
        asyncio.ensure_future(self._answer(data, addr))

    async def _answer(self, data: bytes, addr) -> None:
        response = await answer(self.plan, self.log, data)
        if response is not None and self.transport is not None:
            self.transport.sendto(response, addr)


async def serve(plan: ScopePlan, log: DecisionLog, host: str, port: int) -> tuple[asyncio.DatagramTransport, asyncio.AbstractServer]:
    loop = asyncio.get_running_loop()
    udp, _ = await loop.create_datagram_endpoint(lambda: _Udp(plan, log), local_addr=(host, port))

    async def tcp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            (length,) = struct.unpack("!H", await asyncio.wait_for(reader.readexactly(2), 5))
            response = await answer(plan, log, await asyncio.wait_for(reader.readexactly(length), 5))
            if response is not None:
                writer.write(struct.pack("!H", len(response)) + response)
                await writer.drain()
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
            pass
        finally:
            writer.close()

    return udp, await asyncio.start_server(tcp, host, port)
