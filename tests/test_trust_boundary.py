"""The trust boundary depends on the socket peer being the real socket peer.
An ASGI server with proxy headers enabled silently replaces it, so the condition
is detected and reported rather than assumed away.
"""

import logging

from fastapi.testclient import TestClient

from panopticon.config import Settings
from panopticon.demo_app import create_app
from panopticon.geo import DemoGeoProvider, NullGeoProvider, build_geo_provider
from panopticon.middleware import peer_looks_rewritten


def test_detects_a_rewritten_peer():
    # A proxy appends the client address, it never inserts its own, so the peer
    # turning up inside the chain means something replaced it.
    assert peer_looks_rewritten("185.199.0.7", "185.199.0.7") is True
    assert peer_looks_rewritten("185.199.0.7", "1.2.3.4, 185.199.0.7") is True


def test_normal_proxy_chain_is_not_flagged():
    assert peer_looks_rewritten("10.0.0.5", "203.0.113.9, 10.0.0.9") is False
    assert peer_looks_rewritten("10.0.0.5", None) is False
    assert peer_looks_rewritten(None, "203.0.113.9") is False


def test_rewritten_peer_is_warned_about_once(caplog):
    settings = Settings(trusted_proxies="10.0.0.0/8")
    app = create_app(settings=settings)
    client = TestClient(app, client=("185.199.0.7", 1234))
    with caplog.at_level(logging.WARNING, logger="panopticon.ingest"):
        for _ in range(3):
            client.get("/", headers={"x-forwarded-for": "185.199.0.7"})
    warnings = [r for r in caplog.records if "X-Forwarded-For" in r.getMessage()]
    assert len(warnings) == 1                 # once per instance, not once per request


def test_forged_fingerprint_still_refused_when_the_peer_was_rewritten():
    # The rewrite makes the peer look like an ordinary client, which is untrusted,
    # so the fingerprint is dropped. Failing closed is the point.
    settings = Settings(trusted_proxies="10.0.0.0/8")
    app = create_app(settings=settings)
    client = TestClient(app, client=("185.199.0.7", 1234))
    client.get("/", headers={
        "x-forwarded-for": "185.199.0.7",
        "x-panopticon-ja4": "t13d1516h2_8daaf6152771_e5627efa2ab1",
    })
    assert app.state.store.recent(1)[0].ja4 is None


# --- demonstration geolocation ---

def test_demo_geo_is_deterministic_and_marked_synthetic():
    p = DemoGeoProvider()
    a, b = p.lookup("185.199.0.5"), p.lookup("185.199.0.5")
    assert a == b
    assert a.synthetic is True
    assert a.location_known is True


def test_demo_geo_distinguishes_hosting_from_residential():
    p = DemoGeoProvider()
    assert p.lookup("185.199.0.5").is_hosting is True
    assert p.lookup("203.0.0.9").is_hosting is False


def test_demo_geo_is_off_unless_asked_for():
    assert isinstance(build_geo_provider(Settings()), NullGeoProvider)
    assert isinstance(build_geo_provider(Settings(demo_geo=True)), DemoGeoProvider)
