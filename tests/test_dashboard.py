from fastapi.testclient import TestClient

from panopticon.config import Settings
from panopticon.demo_app import create_app
from panopticon.simulator import build_workload, load_into_store
from panopticon.store import InMemoryStore

TOKEN = "test-token-value"


def app_with(token=TOKEN, loaded=False):
    store = InMemoryStore(capacity=100000)
    if loaded:
        load_into_store(store, build_workload(bots=60, users=20, seed=3))
    app = create_app(store=store, settings=Settings(dashboard_token=token))
    return TestClient(app)


def test_dashboard_closed_when_no_token_configured():
    r = app_with(token="").get("/panopticon/api/state")
    assert r.status_code == 503


def test_missing_or_wrong_token_is_rejected():
    c = app_with()
    assert c.get("/panopticon/api/state").status_code == 401
    assert c.get("/panopticon/api/state", headers={"Authorization": "Bearer nope"}).status_code == 401


def test_valid_token_returns_state_with_security_headers():
    r = app_with().get("/panopticon/api/state", headers={"Authorization": f"Bearer {TOKEN}"})
    assert r.status_code == 200
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["cache-control"] == "no-store"
    assert "default-src 'none'" in r.headers["content-security-policy"]


def test_state_reports_the_campaign():
    r = app_with(loaded=True).get("/panopticon/api/state", headers={"Authorization": f"Bearer {TOKEN}"})
    d = r.json()
    assert d["clusters"], "expected the coordinated cluster to be reported"
    top = d["clusters"][0]
    assert top["size"] == 60
    assert top["risk"] >= 55
    assert any("coordinated cluster" in why for why in top["reasons"])


def test_defence_comparison_is_the_headline():
    # The claim the project rests on, asserted through the API the UI reads.
    r = app_with(loaded=True).get("/panopticon/api/state", headers={"Authorization": f"Bearer {TOKEN}"})
    f = r.json()["defence"]
    assert f["naive_blocked_requests"] == 0        # the per-IP cap stops nothing
    assert f["naive_blocked_sources"] == 0
    assert f["sources_clustered"] == 60            # Panopticon still finds the campaign
    assert f["clusters_found"] == 1


def test_source_timeline_returns_the_sequence():
    c = app_with(loaded=True)
    state = c.get("/panopticon/api/state", headers={"Authorization": f"Bearer {TOKEN}"}).json()
    ip = next(s["ip"] for s in state["sources"] if s["cluster_id"] >= 0)
    d = c.get(f"/panopticon/api/source?ip={ip}",
              headers={"Authorization": f"Bearer {TOKEN}"}).json()
    assert d["ip"] == ip and d["requests"] > 0
    offsets = [r["offset"] for r in d["timeline"]]
    assert offsets == sorted(offsets)              # oldest first, so it reads as a walk
    assert d["timeline"][0]["route"] == "/"


def test_source_timeline_requires_auth_and_handles_unknown():
    c = app_with(loaded=True)
    assert c.get("/panopticon/api/source?ip=1.2.3.4").status_code == 401
    assert c.get("/panopticon/api/source?ip=1.2.3.4",
                 headers={"Authorization": f"Bearer {TOKEN}"}).status_code == 404


def test_console_page_loads_in_a_browser_without_a_token():
    # A browser cannot send an Authorization header when you type a URL into it.
    # Gating the page made the console unreachable by normal browsing, which is
    # why this asserts the opposite of what it used to.
    response = app_with(loaded=True).get("/panopticon")
    assert response.status_code == 200
    assert "Panopticon Console" in response.text


def test_the_page_carries_no_telemetry_of_its_own():
    # Serving it unauthenticated is only safe because it is an empty shell. The
    # page is identical whether the store is full or empty, so it cannot be
    # carrying anything from it. Field names appearing in the rendering code are
    # not data, so compare the bytes rather than grep for words.
    loaded = app_with(loaded=True).get("/panopticon").text
    empty = app_with(loaded=False).get("/panopticon").text
    assert loaded == empty
    for address in ("45.66.", "185.199.", "203.0."):
        assert address not in loaded


def test_data_endpoints_are_still_gated():
    client = app_with(loaded=True)
    assert client.get("/panopticon/api/state").status_code == 401
    assert client.get("/panopticon/api/source?ip=1.2.3.4").status_code == 401


def test_auth_uses_the_settings_the_router_was_built_with():
    # Mounted on a bare app with no dependency override, the guard must read the
    # settings it was given, not a separately resolved global configuration.
    from fastapi import FastAPI

    from panopticon.dashboard import mount_dashboard

    app = FastAPI()
    mount_dashboard(app, InMemoryStore(), Settings(dashboard_token="router-token"))
    c = TestClient(app)
    assert c.get("/panopticon/api/state").status_code == 401
    assert c.get("/panopticon/api/state",
                 headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert c.get("/panopticon/api/state",
                 headers={"Authorization": "Bearer router-token"}).status_code == 200
