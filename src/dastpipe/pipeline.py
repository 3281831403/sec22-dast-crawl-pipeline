"""End to end wiring.

``build`` turns a batch of raw lines into the state every later call works
against; ``search`` answers one condition; ``summarize`` and ``text`` expose
the run summary.

The intake is fed the whole batch in one pass so a very large batch never has
to be materialised twice by the pipeline (the caller's iterable is consumed
once), which keeps peak memory flat when the collector replays a busy hour.

Invalid conditions are rejected with ``{"ok": False, ...}`` before any
counter, cache or meter state is touched, so a battery of malformed requests
leaves the statistics text and the serialized index byte-for-byte unchanged.
"""

from __future__ import annotations

from . import Meter
from . import cache as cache_mod
from . import index as index_mod
from . import ingest as ingest_mod
from . import query as query_mod
from . import report as report_mod

DEFAULT_CAPACITY = 8


def build(lines, capacity=DEFAULT_CAPACITY, meter=None):
    """Build the state for a batch of raw lines.

    The supplied meter (or a fresh internal one) accounts for intake and
    indexing.  The returned state owns a fresh meter for query work so query
    accounting is never polluted by build units; the caller's build meter
    still receives every build charge.
    """
    build_meter = meter if meter is not None else Meter()
    records, reasons = ingest_mod.parse_lines(lines, meter=build_meter)
    index_obj = index_mod.build(records, meter=build_meter)
    return {
        "capacity": capacity,
        "records": records,
        "index": index_obj,
        "cache": cache_mod.Cache(capacity),
        "meter": Meter(),
        "stats": {
            "accepted": len(records),
            "rejected": sum(reasons.values()),
            "reject_reasons": reasons,
            "requests": 0,
            "hits": 0,
        },
    }


def search(state, spec):
    """Answer one condition; ``{"ok": bool, "hits": [...]}``.

    Malformed conditions yield ``ok: False`` with an empty hit list and do
    not mutate the state.  Successful answers are fresh lists of fresh
    dictionaries owned by the caller.
    """
    ok, reason = query_mod.validate(spec)
    if not ok:
        return {"ok": False, "error": reason, "hits": []}

    hits = query_mod.run(state["index"], state["cache"], spec, meter=state["meter"])
    state["stats"]["requests"] += 1
    state["stats"]["hits"] += len(hits)
    return {"ok": True, "hits": hits}


def summarize(state):
    """Return the run summary for a state."""
    return report_mod.build(state)


def text(state):
    """Return the rendered run summary for a state."""
    return report_mod.render(report_mod.build(state))
