"""Where enriched events land for the feature extractor to read. Bounded window,
newest first. The in-memory store is the tested default; Redis is for persistence
across restarts and multiple workers.
"""

from __future__ import annotations

import logging
from collections import deque
from itertools import islice
from typing import Protocol

from panopticon.models import ConnectionEvent


class EventStore(Protocol):
    def add(self, event: ConnectionEvent) -> None: ...
    def recent(self, limit: int = 100) -> list[ConnectionEvent]: ...
    def count(self) -> int: ...


class InMemoryStore:
    def __init__(self, capacity: int = 10000):
        self._events: deque[ConnectionEvent] = deque(maxlen=capacity)

    def add(self, event: ConnectionEvent) -> None:
        self._events.append(event)

    def recent(self, limit: int = 100) -> list[ConnectionEvent]:
        # Read newest-first straight off the right of the deque, taking only what
        # was asked for. Copying the whole deque and slicing would be O(capacity)
        # on a call that runs on every dashboard refresh.
        return list(islice(reversed(self._events), limit))

    def count(self) -> int:
        return len(self._events)


class RedisStore:
    """Events in a capped Redis list, newest at the head. The key carries a TTL
    so records expire on their own even if nothing purges them."""

    def __init__(
        self,
        client,
        key: str = "panopticon:events",
        capacity: int = 10000,
        retention_days: int = 30,
    ):
        self._r = client
        self._key = key
        self._cap = capacity
        self._ttl = max(1, retention_days) * 86400

    def add(self, event: ConnectionEvent) -> None:
        p = self._r.pipeline()
        p.lpush(self._key, event.to_json())
        p.ltrim(self._key, 0, self._cap - 1)
        p.expire(self._key, self._ttl)
        p.execute()

    def recent(self, limit: int = 100) -> list[ConnectionEvent]:
        # Shared storage can contain records this process did not write: a
        # truncated write from a crash, an operator's edit, an older format after
        # an upgrade. One of those should cost a single record, not the whole
        # window, because losing the window means losing visibility entirely.
        events = []
        skipped = 0
        for item in self._r.lrange(self._key, 0, limit - 1):
            try:
                events.append(ConnectionEvent.from_json(_text(item)))
            except Exception:
                skipped += 1
        if skipped:
            logging.getLogger("panopticon.store").warning(
                "skipped %d unreadable record(s) in %s", skipped, self._key
            )
        return events

    def count(self) -> int:
        return int(self._r.llen(self._key))


def _text(x) -> str:
    return x.decode() if isinstance(x, (bytes, bytearray)) else x


def build_store(settings) -> EventStore:
    """Redis when configured, otherwise an in-process window.

    The in-process store belongs to one worker. Run several workers without Redis
    and each sees only its share of the traffic, so coordination that is obvious
    across the whole stream can fall below the clustering threshold in every
    individual worker. That failure is quiet, which is why it is logged.
    """
    capacity = getattr(settings, "event_capacity", 10000)
    url = getattr(settings, "redis_url", "")
    if url:
        import redis

        client = redis.Redis.from_url(url, decode_responses=True)
        return RedisStore(client, capacity=capacity,
                          retention_days=getattr(settings, "retention_days", 30))
    if getattr(settings, "environment", "development") == "production":
        logging.getLogger("panopticon.store").warning(
            "using the in-process event window in production. Run a single worker, "
            "or set PANOPTICON_REDIS_URL so every worker shares one view."
        )
    return InMemoryStore(capacity=capacity)
