"""Bounded store for assembled index postings / result answers.

The store is keyed by an opaque key the query layer builds (a host name here).
When it is full the least recently used resident is evicted via an ordered
mapping, which is deterministic: the same condition stream on a rebuilt state
produces the same admission and eviction sequence, so answers and accounting
stay reproducible run to run and independent of hash randomisation.

``capacity <= 0`` disables retention entirely: every lookup is a miss and
nothing is kept, which is what the capacity-0 contract slot requires.
"""

from __future__ import annotations

from collections import OrderedDict


class Cache:
    """A small deterministic LRU key/value store with a bounded resident count."""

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

    def __contains__(self, key):
        return key in self._data
