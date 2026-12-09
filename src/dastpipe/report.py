"""Run summary / statistics panel.

The panel has a fixed eleven-field schema (see
``tests/test_public.py::test_summary_schema_complete``):

``accepted``, ``rejected``, ``reject_reasons``, ``records``, ``hosts``,
``requests``, ``hits``, ``cache_hits``, ``cache_misses``, ``top_hosts`` and
``version``.

Rendering is fully deterministic: no wall-clock reading and no randomness, so
rebuilding the same batch produces byte-identical panel text and rejected
requests never perturb the panel.  ``top_hosts`` lists the at most three
busiest host names, ties broken by name.
"""

from __future__ import annotations

import json

from . import __version__

TOP_HOSTS_LIMIT = 3

PANEL_KEYS = (
    "accepted",
    "rejected",
    "reject_reasons",
    "records",
    "hosts",
    "requests",
    "hits",
    "cache_hits",
    "cache_misses",
    "top_hosts",
    "version",
)


def build(state):
    """Collect the eleven panel fields for a run state."""
    stats = state.get("stats", {})
    records = state.get("records")
    if records is None:
        records = state.get("index", {}).get("records", [])

    host_counts = {}
    for record in records:
        host = record.get("host")
        host_counts[host] = host_counts.get(host, 0) + 1

    top_hosts = [
        host
        for host, _count in sorted(host_counts.items(), key=lambda item: (-item[1], item[0]))[
            :TOP_HOSTS_LIMIT
        ]
    ]

    cache = state.get("cache")
    if cache is not None:
        cache_stats = cache.stats()
        cache_hits = cache_stats.get("hits", 0)
        cache_misses = cache_stats.get("misses", 0)
    else:
        cache_hits = 0
        cache_misses = 0

    accepted = int(stats.get("accepted", len(records)))
    rejected = int(stats.get("rejected", 0))
    return {
        "accepted": accepted,
        "rejected": rejected,
        "reject_reasons": dict(stats.get("reject_reasons", {})),
        # ``records`` is the number of usable (accepted, indexed) records.
        "records": accepted,
        "hosts": len(host_counts),
        "requests": int(stats.get("requests", 0)),
        "hits": int(stats.get("hits", 0)),
        "cache_hits": int(cache_hits),
        "cache_misses": int(cache_misses),
        "top_hosts": top_hosts,
        "version": str(__version__),
    }


def render(report):
    """Render a summary as deterministic JSON text."""
    return json.dumps(report, indent=1)
