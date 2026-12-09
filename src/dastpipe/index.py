"""Key index over accepted records.

The index keeps the canonical record payloads next to host postings (ids in
acceptance order), so a lookup touches only the records of the requested host.
Severity floors are answered from the canonical numeric ranks at query time.

Persistence uses a small deterministic binary codec (no wall clock, no random
ordering): the five fields a hit can contain are encoded with deduplicated
host/path vocabularies and varint integers.  :func:`deserialize` rebuilds the
same index shape and re-encoding the restored index yields byte-identical
output, which makes the on-disk form a stable round trip.
"""

from __future__ import annotations

import json

from . import Meter
from .ingest import LEVELS, RANK

_MAGIC = "DA21"  # legacy JSON payload magic, still understood on read
_CODEC_MAGIC = b"DCP1"
_CODEC_VERSION = 1


def severity_rank(severity):
    """Numeric rank for a severity name; unknown names sort with the lowest."""
    return RANK.get(severity, 0)


def make_index(records, postings=None):
    """Build the index dict shared by :func:`build` and :func:`deserialize`."""
    if postings is None:
        postings = {}
        for record in records:
            postings.setdefault(record["host"], []).append(record["id"])
    ranks = [severity_rank(record["severity"]) for record in records]
    return {
        "records": records,
        "ranks": ranks,
        "postings": postings,
        "hosts": sorted(postings),
        "vocab": sorted(postings),
    }


def build(records, meter=None):
    """Build the index; one unit is charged per record filed."""
    meter = meter if meter is not None else Meter()
    postings = {}
    for record in records:
        meter.charge(1)
        postings.setdefault(record["host"], []).append(record["id"])
    return make_index(records, postings)


# ---------------------------------------------------------------------------
# Compact binary codec
#
# Layout (all integers are unsigned LEB128 varints unless noted):
#   magic b"DCP1" | version u8
#   host vocabulary: count varint, then each entry [len varint][utf8 bytes]
#   path vocabulary: same framing
#   record count varint
#   per record, in id order: ts varint | host index varint | severity rank u8
#                           | path index varint
# Postings are derived from the records on decode.
# ---------------------------------------------------------------------------


def _encode_varint(value):
    value = int(value)
    if value < 0:
        raise ValueError("varint supports non-negative integers only")
    out = bytearray()
    while value > 0x7F:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value & 0x7F)
    return bytes(out)


class _Reader:
    def __init__(self, data):
        self.data = data
        self.pos = 0

    def byte(self):
        if self.pos >= len(self.data):
            raise ValueError("truncated index payload")
        value = self.data[self.pos]
        self.pos += 1
        return value

    def varint(self):
        result = 0
        shift = 0
        while True:
            byte = self.byte()
            result |= (byte & 0x7F) << shift
            if not byte & 0x80:
                return result
            shift += 7
            if shift > 63:
                raise ValueError("varint too long")

    def text(self):
        length = self.varint()
        start = self.pos
        end = start + length
        if end > len(self.data):
            raise ValueError("truncated string in index payload")
        self.pos = end
        return self.data[start:end].decode("utf-8")


def _vocabulary(values):
    """First-appearance vocabulary and the index of every value."""
    table = []
    index = {}
    for value in values:
        if value not in index:
            index[value] = len(table)
            table.append(value)
    return table, index


def serialize(index):
    """Write the index out as deterministic compact bytes."""
    records = index["records"]
    hosts, host_index = _vocabulary(record["host"] for record in records)
    paths, path_index = _vocabulary(record["path"] for record in records)

    out = bytearray(_CODEC_MAGIC)
    out.append(_CODEC_VERSION)

    out += _encode_varint(len(hosts))
    for host in hosts:
        raw = host.encode("utf-8")
        out += _encode_varint(len(raw))
        out += raw

    out += _encode_varint(len(paths))
    for path in paths:
        raw = path.encode("utf-8")
        out += _encode_varint(len(raw))
        out += raw

    out += _encode_varint(len(records))
    for record in records:
        out += _encode_varint(record["ts"])
        out += _encode_varint(host_index[record["host"]])
        out.append(severity_rank(record["severity"]) & 0xFF)
        out += _encode_varint(path_index[record["path"]])
    return bytes(out)


def _deserialize_codec(data):
    reader = _Reader(data[len(_CODEC_MAGIC):])
    version = reader.byte()
    if version != _CODEC_VERSION:
        raise ValueError("unknown index codec version")

    host_count = reader.varint()
    hosts = [reader.text() for _ in range(host_count)]
    path_count = reader.varint()
    paths = [reader.text() for _ in range(path_count)]

    record_count = reader.varint()
    records = []
    postings = {}
    for record_id in range(record_count):
        timestamp = reader.varint()
        host = hosts[reader.varint()]
        rank = reader.byte()
        path = paths[reader.varint()]
        if rank >= len(LEVELS):
            raise ValueError("unknown severity rank in index payload")
        record = {
            "id": record_id,
            "ts": timestamp,
            "host": host,
            "severity": LEVELS[rank],
            "path": path,
            # Fields not needed by retrieval are not part of the compact
            # payload; keep the documented Record shape stable.
            "status": 0,
            "banner": "",
        }
        records.append(record)
        postings.setdefault(host, []).append(record_id)

    if reader.pos != len(reader.data):
        raise ValueError("trailing bytes in index payload")
    return make_index(records, postings)


def _deserialize_legacy_json(data):
    payload = json.loads(data.decode("utf-8"))
    if not isinstance(payload, dict) or payload.get("magic") != _MAGIC:
        raise ValueError("unknown index payload")
    records = payload["records"]
    postings = {key: list(ids) for key, ids in payload["postings"].items()}
    for position, record in enumerate(records):
        record["id"] = position
    return make_index(records, postings)


def deserialize(data):
    """Rebuild an index from :func:`serialize` output (or the legacy JSON)."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    if data[: len(_CODEC_MAGIC)] == _CODEC_MAGIC:
        return _deserialize_codec(data)
    return _deserialize_legacy_json(data)
