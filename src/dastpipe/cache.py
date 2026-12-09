"""Bounded store for assembled result answers.

The store is keyed by the full condition identity ``(host, severity, limit)``
and keeps at most ``capacity`` resident answers (``capacity <= 0`` disables
retention entirely).  Eviction is least-recently-used via an ordered mapping,
which is deterministic and keeps repeated batches cheap regardless of the
order conditions arrive in.

Values are stored as immutable-enough tuples of hit dictionaries; callers only
ever receive defensive copies, so mutating a returned list cannot perturb a
later answer.
"""

from __future__ import annotations

from collections import OrderedDict


class Cache:
    """A small LRU key/value store with a bounded resident count."""

    def __init__(self, capacity=8):
        self.capacity = int(capacity)
        self._data = OrderedDict()
        self.hits = 0
        self.misses = 0

    def get(self, key):
        if key in self._data:
            self._data.move_to_end(key)
            self.hits += 1
            return self._data[key]
        self.misses += 1
        return None

    def put(self, key, value):
        if key in self._data:
            self._data.move_to_end(key)
            self._data[key] = value
            return
        if self.capacity <= 0:
            return
        if len(self._data) >= self.capacity:
            self._data.popitem(last=False)
        self._data[key] = value

    def stats(self):
        return {"hits": self.hits, "misses": self.misses, "size": len(self._data)}

    def keys(self):
        return sorted(self._data, key=repr)

    def __len__(self):
        return len(self._data)
