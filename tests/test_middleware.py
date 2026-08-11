from fastapi.testclient import TestClient

from panopticon.config import Settings
from panopticon.demo_app import create_app


def client_with(settings=None, peer=("testclient", 50000)):
    settings = settings or Settings()
    app = create_app(settings=settings)
    return TestClient(app, client=peer), app.state.store


def test_request_is_recorded_with_fingerprint_signals():
    client, store = client_with()
    client.get("/", headers={"user-agent": "curl/8.0"})
    ev = store.recent(1)[0]
    assert ev.path == "/" and ev.method == "GET" and ev.status == 200
    assert ev.user_agent == "curl/8.0"
    assert ev.header_order_hash and len(ev.header_order_hash) == 16
    assert ev.geo.location_known is False        # null provider, no database


def test_ja4_header_from_edge_is_captured():
    # Only trusted when it arrives over the internal hop from the edge. See
    # tests/test_hardening.py for the spoofing side of this contract.
    settings = Settings(trusted_proxies="10.0.0.0/8")
    client, store = client_with(settings=settings, peer=("10.0.0.5", 1234))
    fp = "t13d1516h2_8daaf6152771_b186095e22b6"
    client.get("/", headers={"x-panopticon-ja4": fp})
    assert store.recent(1)[0].ja4 == fp


def test_spoofed_xff_is_resolved_correctly_end_to_end():
    # Peer is the trusted proxy; the forged leading XFF entry must be ignored.
    settings = Settings(trusted_proxies="10.0.0.0/8")
    client, store = client_with(settings=settings, peer=("10.0.0.5", 1234))
    client.get("/", headers={"x-forwarded-for": "1.2.3.4, 203.0.113.9"})
    assert store.recent(1)[0].ip == "203.0.113.9"


def test_untrusted_peer_ignores_xff_end_to_end():
    settings = Settings(trusted_proxies="10.0.0.0/8")
    client, store = client_with(settings=settings, peer=("198.51.100.7", 1234))
    client.get("/", headers={"x-forwarded-for": "203.0.113.9"})
    assert store.recent(1)[0].ip == "198.51.100.7"


def test_each_request_records_one_event():
    client, store = client_with()
    client.get("/")
    client.get("/search?q=x")
    client.post("/login")
    assert store.count() == 3
    assert [e.path for e in store.recent(3)] == ["/login", "/search", "/"]
