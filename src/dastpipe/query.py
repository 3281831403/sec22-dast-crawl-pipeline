"""Condition validation and hit assembly.

A condition is exactly ``{"host": str, "min_severity": str, "limit": int}``;
any extra key, missing key, unknown severity, non-string host or out-of-range
/boolean limit is rejected before any state (counter, cache or meter) is
touched.

Assembly reads the host posting from the index.  The sorted posting (record
ids, newest timestamp first with acceptance id as the tie breaker) is cached per
host as an immutable tuple, so the posting is scanned and metered only on a
cache miss; every answer is built from fresh hit dictionaries the caller may
mutate freely.  The severity floor is applied while walking the ordering and
assembly stops once ``limit`` hits are collected, which is identical to the
independent reference's filter -> sort -> trim order because the global
posting order already is the reference ordering.
"""

from __future__ import annotations

import re

from . import Meter
from .ingest import RANK

LIMIT_MIN = 1
LIMIT_MAX = 50

_HOST = re.compile(r"[a-z0-9][a-z0-9.-]{2,38}\.[a-z]{2,6}\Z")

_REQUIRED_KEYS = frozenset(("host", "min_severity", "limit"))


def validate(spec):
    """Return ``(ok, reason)`` for a condition.

    The schema is exact: no missing and no extra keys.  On failure ``reason``
    is a stable short code; the caller must reject the request without
    touching counters, caches or meters.
    """
    if not isinstance(spec, dict):
        return False, "bad_spec"
    if frozenset(spec.keys()) != _REQUIRED_KEYS:
        return False, "bad_schema"

    key = spec["host"]
    if not isinstance(key, str) or not _HOST.match(key):
        return False, "bad_host"

    severity = spec["min_severity"]
    if not isinstance(severity, str) or severity not in RANK:
        return False, "bad_severity"

    limit = spec["limit"]
    if isinstance(limit, bool) or not isinstance(limit, int):
        return False, "bad_limit"
    if limit < LIMIT_MIN or limit > LIMIT_MAX:
        return False, "bad_limit"
    return True, ""


def _hit(record):
    return {
        "id": record["id"],
        "ts": record["ts"],
        "host": record["host"],
        "severity": record["severity"],
        "path": record["path"],
    }


def run(index, cache, spec, meter=None):
    """Assemble the hits for an already validated condition."""
    meter = meter if meter is not None else Meter()
    host = spec["host"]
    floor = RANK[spec["min_severity"]]
    limit = spec["limit"]

    posting = cache.get(host)
    if posting is None:
        records = index["records"]
        candidate_ids = []
        for record_id in index["postings"].get(host, ()):
            meter.charge(1)
            candidate_ids.append(record_id)
        candidate_ids.sort(key=lambda record_id: (-records[record_id]["ts"], record_id))
        posting = tuple(candidate_ids)
        cache.put(host, posting)

    records = index["records"]
    ranks = index.get("ranks")
    hits = []
    for record_id in posting:
        if ranks is not None:
            rank = ranks[record_id]
        else:
            rank = RANK.get(records[record_id]["severity"], 0)
        if rank >= floor:
            hits.append(_hit(records[record_id]))
            if len(hits) >= limit:
                break
    return hits
