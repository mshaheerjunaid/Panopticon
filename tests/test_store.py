import fakeredis
import pytest

from panopticon.models import ConnectionEvent, GeoResult, utcnow_iso
from panopticon.store import InMemoryStore, RedisStore


def make_event(path):
    return ConnectionEvent(
        ts=utcnow_iso(), request_id=path, ip="203.0.113.9",
        method="GET", path=path, status=200,
        geo=GeoResult(asn=14061, city="Frankfurt"),
    )


@pytest.fixture(params=["memory", "redis"])
def store(request):
    if request.param == "memory":
        return InMemoryStore(capacity=5)
    client = fakeredis.FakeStrictRedis(decode_responses=True)
    return RedisStore(client, capacity=5)


def test_add_and_count(store):
    store.add(make_event("/a"))
    store.add(make_event("/b"))
    assert store.count() == 2


def test_recent_is_newest_first(store):
    for p in ["/a", "/b", "/c"]:
        store.add(make_event(p))
    paths = [e.path for e in store.recent(10)]
    assert paths == ["/c", "/b", "/a"]


def test_recent_respects_limit(store):
    for p in ["/a", "/b", "/c"]:
        store.add(make_event(p))
    assert len(store.recent(2)) == 2


def test_capacity_is_bounded(store):
    for i in range(8):                     # capacity is 5
        store.add(make_event(f"/{i}"))
    assert store.count() == 5
    assert store.recent(1)[0].path == "/7"


def test_redis_round_trip_preserves_nested_geo():
    client = fakeredis.FakeStrictRedis(decode_responses=True)
    s = RedisStore(client)
    s.add(make_event("/x"))
    got = s.recent(1)[0]
    assert got.geo.asn == 14061 and got.geo.city == "Frankfurt"
