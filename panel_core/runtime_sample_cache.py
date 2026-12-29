"""Small thread-safe runtime sample cache; no persistence or network I/O under lock."""
from threading import Lock
from time import monotonic


class RuntimeSampleCache:
    def __init__(self, entries, *, capacity=4096, ttl=5, clock=monotonic):
        if capacity < 1 or ttl <= 0:
            raise ValueError('invalid sample cache limits')
        self.entries = entries
        self.capacity = capacity
        self.ttl = ttl
        self.clock = clock
        self.lock = Lock()

    def get(self, key):
        with self.lock:
            entry = self.entries.get(key)
            if entry is None:
                return None
            if self.clock() - entry[0] >= self.ttl:
                self.entries.pop(key, None)
                return None
            return entry[1]

    def put(self, key, value, *, sampled_at):
        with self.lock:
            old = self.entries.get(key)
            # A slower, earlier request must not overwrite a newer sample.
            if old is not None and old[0] > sampled_at:
                return
            if self.clock() - sampled_at >= self.ttl:
                return
            self.entries.pop(key, None)
            self.entries[key] = (sampled_at, value)
            while len(self.entries) > self.capacity:
                self.entries.pop(next(iter(self.entries)))
