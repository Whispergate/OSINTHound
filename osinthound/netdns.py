"""Minimal DNS client over UDP (stdlib only): A via getaddrinfo, MX/TXT/NS
via hand-rolled packets. Server is injectable for offline tests."""

from __future__ import annotations

import random
import socket
import struct

DEFAULT_RESOLVERS = ["1.1.1.1", "8.8.8.8"]

TYPE_A, TYPE_NS, TYPE_CNAME, TYPE_MX, TYPE_TXT = 1, 2, 5, 15, 16


def _encode_name(name: str) -> bytes:
    # validate before encoding: an empty label ("a..com") would emit a
    # zero-length byte that terminates the name and silently queries the
    # wrong host, and DNS caps labels at 63 and full names at 255 bytes
    labels = name.rstrip(".").split(".")
    if not labels or any(not label for label in labels):
        raise ValueError(f"invalid DNS name (empty label): {name!r}")
    encoded = []
    for part in labels:
        raw = part.encode("idna") if not part.isascii() else part.encode()
        if not 1 <= len(raw) <= 63:
            raise ValueError(f"invalid DNS label length: {part!r}")
        encoded.append(raw)
    total = sum(len(raw) + 1 for raw in encoded) + 1
    if total > 255:
        raise ValueError(f"DNS name exceeds 255 bytes: {name!r}")
    out = b"".join(bytes([len(raw)]) + raw for raw in encoded)
    return out + b"\x00"


def build_query(name: str, qtype: int, txid: int | None = None) -> bytes:
    tid = txid if txid is not None else random.randint(1, 0xFFFF)
    header = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    return header + _encode_name(name) + struct.pack(">HH", qtype, 1)


def _skip_name(data: bytes, offset: int) -> int:
    while True:
        length = data[offset]
        if length == 0:
            return offset + 1
        if length & 0xC0 == 0xC0:
            return offset + 2
        offset += 1 + length


def parse_response(data: bytes, txid: int | None = None) -> list[tuple[int, str]]:
    """Return [(rtype, rdata)] for answer records; nofollow CNAME chains.

    A truncated or malformed datagram yields [] rather than raising, and when
    txid is given a reply with a different transaction id is dropped (a
    spoofed or stale datagram arriving on the same socket must not be parsed).
    """
    if len(data) < 12:
        return []
    if txid is not None and data[:2] != struct.pack(">H", txid):
        return []
    try:
        _tid, flags, _qd, ancount, _ns, _ar = struct.unpack(">HHHHHH", data[:12])
        if flags & 0x0F != 0:  # rcode nonzero
            return []
        offset = 12
        # skip the question section
        for _ in range(1):
            offset = _skip_name(data, offset)
            offset += 4
        records: list[tuple[int, str]] = []
        for _ in range(ancount):
            offset = _skip_name(data, offset)
            rtype, _class, _ttl, rdlength = struct.unpack(
                ">HHIH", data[offset:offset + 10])
            offset += 10
            rdata = data[offset:offset + rdlength]
            offset += rdlength
            if len(rdata) < rdlength:
                break  # answer record truncated by the packet boundary
            if rtype == TYPE_A and rdlength == 4:
                records.append((rtype, socket.inet_ntoa(rdata)))
            elif rtype == TYPE_MX and rdlength >= 3:
                pref = struct.unpack(">H", rdata[:2])[0]
                name = _read_name(data, offset - rdlength + 2)
                records.append((rtype, f"{pref} {name}"))
            elif rtype == TYPE_TXT:
                chunks, pos = [], 0
                while pos < len(rdata):
                    ln = rdata[pos]
                    chunks.append(rdata[pos + 1:pos + 1 + ln].decode("utf-8", "replace"))
                    pos += 1 + ln
                records.append((rtype, "".join(chunks)))
            elif rtype == TYPE_NS or rtype == TYPE_CNAME:
                records.append((rtype, _read_name(data, offset - rdlength)))
        return records
    except (struct.error, IndexError):
        # truncated or hostile reply: treat as no answer
        return []


def _read_name(data: bytes, offset: int) -> str:
    labels, jumped, seen = [], False, set()
    pos = offset
    while True:
        if pos in seen:
            break
        seen.add(pos)
        length = data[pos]
        if length == 0:
            if not jumped:
                pos += 1
            break
        if length & 0xC0 == 0xC0:
            pointer = struct.unpack(">H", data[pos:pos + 2])[0] & 0x3FFF
            pos = pointer
            jumped = True
            continue
        # DNS wire labels are ASCII (IDN names arrive punycode-encoded as
        # xn--); the idna codec cannot take an errors= handler and crashes
        # on real answers, so decode as ascii with replacement
        labels.append(data[pos + 1:pos + 1 + length].decode("ascii", "replace"))
        pos += 1 + length
    return ".".join(labels)


def resolve(name: str, qtype: int, server: str | None = None,
            timeout: float = 3.0) -> list[str]:
    """Query one type; returns rdata strings. Empty list on any failure."""
    if qtype == TYPE_A:
        try:
            infos = socket.getaddrinfo(name, None, socket.AF_INET)
        except socket.gaierror:
            return []
        return sorted({info[4][0] for info in infos})
    server = server or DEFAULT_RESOLVERS[0]
    query = build_query(name, qtype)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(query, (server, 53))
            data, _ = sock.recvfrom(4096)
    except (OSError, TimeoutError):
        return []
    # only accept replies whose transaction id matches our query
    return [rdata for rtype, rdata
            in parse_response(data, txid=struct.unpack(">H", query[:2])[0])
            if rtype == qtype]
