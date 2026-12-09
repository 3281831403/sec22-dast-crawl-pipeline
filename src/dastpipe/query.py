"""Condition validation and hit assembly.

A condition is exactly ``{"host": str, "min_severity": str, "limit": int}``;
any extra key, unknown severity, non-string host or out-of-range / boolean
limit is rejected before any state is touched.

Assembly matches the independent reference reading: candidates are the accepted
records of the requested host whose severity rank reaches the floor, ordered
newest timestamp first with acceptance id as the tie breaker, and only then
trimmed to ``limit``.  Answers are cached by the full condition and handed out
as fresh copies so callers cannot mutate cached conclusions.
"""

from __future__ import annotations

import re

from . import Meter
from .ingest import LEVELS, RANK

LIMIT_MIN = 1
LIMIT_MAX = 50

# Hosts in this pipeline are the dotted lowercase names produced by intake;
# the same grammar the ingestion validator uses.
_HOST = re.compile(r"[a-z0-9][a-z0-9.-]{2,38}\.[a-z]{2,6}\Z")

_REQUIRED_KEYS = frozenset(("host", "min_severity", "limit"))


def validate(spec):
    """Return ``(ok, reason)`` for a condition.

    The condition schema is exact: no missing and no extra keys.  On failure
    ``reason`` is a stable short code; the caller must reject the request
    without touching counters or caches.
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


def _copies(hits):
    return [dict(hit) for hit in hits]


def run(index, cache, spec, meter=None):
    """Assemble the hits for an already validated condition."""
    meter = meter if meter is not None else Meter()
    host = spec["host"]
    floor = RANK[spec["min_severity"]]
    limit = spec["limit"]
    cache_key = (host, spec["min_severity"], limit)

    cached = cache.get(cache_key)
    if cached is not None:
        return _copies(cached)

    candidates = []
    # Postings are ascending acceptance ids; charge one abstract unit per
    # candidate record the lookup touches.
    for record_id in index["postings"].get(host, ()):  # noqa: SIM118
        meter.charge(1)
        record = index["records"][record_id]
        if RANK.get(record["severity"], 0) >= floor:
            candidates.append(record)

    candidates.sort(key=lambda record: (-record["ts"], record["id"]))
    selected = candidates[:limit]
    hits = [_hit(record) for record in selected]

    # Store the canonical answer; only defensive copies leave this function.
    cache.put(cache_key, tuple(hits))
    return _copies(hits)
