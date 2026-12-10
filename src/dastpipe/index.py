"""Key index over accepted records.

The index keeps per-host postings (record ids in acceptance order) next to the
record payloads so a lookup touches only the records of the requested host.
Severity floors are answered from canonical numeric ranks built at indexing
time; unknown names defensively rank as the lowest tier (intake never admits
one, but a restored payload must not crash a query).

Persistence is a small deterministic binary codec (no wall clock, no random
ordering, no hash-seed dependence): string vocabularies are length-framed
UTF-8 and integers are unsigned LEB128 varints.  Every Record field round
trips; postings are derived from the records on decode, so re-encoding a
restored index yields byte-identical output.  A legacy JSON payload carrying
the old ``DA21`` magic is still readable.
"""

from __future__ import annotations

import json

from . import Meter
from .ingest import LEVELS, RANK

_MAGIC_JSON = "DA21"
_CODEC_MAGIC = b"DCP2"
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
# Compact deterministic binary codec.
#
# Layout (integers are unsigned LEB128 varints unless noted):
#   magic b"DCP2" | version u8
#   host vocabulary:  count varint, then [byte length varint][utf8 bytes]...
#   path vocabulary:   same framing
#   banner vocabulary: same framing
#   record count varint
#   per record in id order: ts varint | host index varint | rank u8
#                           | path index varint | status varint
#                           | banner index varint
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


def _encode_table(values):
    out = bytearray(_encode_varint(len(values)))
    for value in values:
        raw = value.encode("utf-8")
        out += _encode_varint(len(raw))
        out += raw
    return bytes(out)


def _read_table(reader):
    count = reader.varint()
    return [reader.text() for _ in range(count)]


def serialize(index):
    """Write the index out as deterministic compact bytes."""
    records = index["records"]
    hosts, host_index = _vocabulary(record["host"] for record in records)
    paths, path_index = _vocabulary(record["path"] for record in records)
    banners, banner_index = _vocabulary(record.get("banner", "") for record in records)

    out = bytearray(_CODEC_MAGIC)
    out.append(_CODEC_VERSION)
    out += _encode_table(hosts)
    out += _encode_table(paths)
    out += _encode_table(banners)

    out += _encode_varint(len(records))
    for record in records:
        out += _encode_varint(record["ts"])
        out += _encode_varint(host_index[record["host"]])
        out.append(severity_rank(record["severity"]) & 0xFF)
        out += _encode_varint(path_index[record["path"]])
        out += _encode_varint(int(record.get("status", 0)))
        out += _encode_varint(banner_index.get(record.get("banner", ""), 0))
    return bytes(out)


def _deserialize_codec(data):
    reader = _Reader(data[len(_CODEC_MAGIC):])
    version = reader.byte()
    if version != _CODEC_VERSION:
        raise ValueError("unknown index codec version")

    hosts = _read_table(reader)
    paths = _read_table(reader)
    banners = _read_table(reader)
    record_count = reader.varint()

    records = []
    postings = {}
    for record_id in range(record_count):
        timestamp = reader.varint()
        host = hosts[reader.varint()]
        rank = reader.byte()
        path = paths[reader.varint()]
        status = reader.varint()
        banner = banners[reader.varint()]
        if rank >= len(LEVELS):
            raise ValueError("unknown severity rank in index payload")
        record = {
            "id": record_id,
            "ts": timestamp,
            "host": host,
            "severity": LEVELS[rank],
            "path": path,
            "status": status,
            "banner": banner,
        }
        records.append(record)
        postings.setdefault(host, []).append(record_id)

    if reader.pos != len(reader.data):
        raise ValueError("trailing bytes in index payload")
    return make_index(records, postings)


def _deserialize_legacy_json(data):
    payload = json.loads(data.decode("utf-8"))
    if not isinstance(payload, dict) or payload.get("magic") != _MAGIC_JSON:
        raise ValueError("unknown index payload")
    records = list(payload["records"])
    postings = {key: list(ids) for key, ids in payload["postings"].items()}
    for position, record in enumerate(records):
        record["id"] = position
    return make_index(records, postings)


def deserialize(data):
    """Rebuild an index from :func:`serialize` output (or legacy JSON)."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    if data[: len(_CODEC_MAGIC)] == _CODEC_MAGIC:
        return _deserialize_codec(data)
    return _deserialize_legacy_json(data)
