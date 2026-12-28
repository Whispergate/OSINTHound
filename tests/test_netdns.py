"""netdns parser tests: transaction ids, truncation, round trips."""

from __future__ import annotations

import struct

import pytest

from osinthound import netdns
from osinthound.netdns import (TYPE_A, TYPE_CNAME, TYPE_MX, TYPE_NS,
                               TYPE_TXT, _read_name, build_query,
                               parse_response)


def _header(tid: int, ancount: int = 0) -> bytes:
    return struct.pack(">HHHHHH", tid, 0x8180, 1, ancount, 0, 0)


def _question(name: str = "example.com") -> bytes:
    query = build_query(name, TYPE_A, txid=0x1234)
    return query[12:]  # question section follows the 12-byte header


def _answer_a(ip: str = "93.184.216.34", name: str = "example.com") -> bytes:
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    return (labels + b"\x00" + struct.pack(">HHIH", TYPE_A, 1, 300, 4)
            + bytes(int(p) for p in ip.split(".")))


def test_parse_response_round_trip():
    data = _header(0x1234, 1) + _question() + _answer_a()
    records = parse_response(data, txid=0x1234)
    assert (TYPE_A, "93.184.216.34") in records


def test_parse_response_drops_wrong_transaction_id():
    data = _header(0x4321, 1) + _question() + _answer_a()
    # a spoofed or stale datagram with a different tid must be ignored
    assert parse_response(data, txid=0x1234) == []


def test_parse_response_tolerates_truncated_answers():
    good = _header(0x1234, 1) + _question() + _answer_a()
    # cut into the answer record header
    for cut in (len(good) - 1, len(good) - 5, len(good) - 11):
        assert parse_response(good[:cut], txid=0x1234) == []


def test_parse_response_tolerates_hostile_name_pointer():
    # answer whose name points past the end of the packet
    body = struct.pack(">H", 0x3FFF) + _answer_a()
    data = _header(0x1234, 1) + _question() + body
    assert parse_response(data, txid=0x1234) == []


def test_parse_response_mx_and_txt():
    name = b"\x07example\x03com\x00"
    mx_rdata = struct.pack(">H", 10) + b"\x04mail\x00"
    mx = name + struct.pack(">HHIH", TYPE_MX, 1, 300, len(mx_rdata)) + mx_rdata
    txt = name + struct.pack(">HHIH", TYPE_TXT, 1, 300, 6) + \
        b"\x05hello"
    data = _header(0x1234, 2) + _question() + mx + txt
    records = parse_response(data, txid=0x1234)
    assert (TYPE_MX, "10 mail") in records
    assert (TYPE_TXT, "hello") in records


def test_build_query_encodes_names_and_txid():
    query = build_query("example.com", TYPE_A, txid=0x1234)
    assert query[:2] == b"\x12\x34"
    assert b"\x07example\x03com\x00" in query
    # an empty label would terminate the name early and query the wrong host
    with pytest.raises(ValueError):
        build_query("a..com", TYPE_A)


def test_read_name_follows_pointers():
    # pointer at offset 12 back to offset 0's name
    name = b"\x03www\x07example\x03com\x00"
    data = name + b"\xc0\x00"
    assert _read_name(data, len(name)) == "www.example.com"
