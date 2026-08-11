"""Hardening checks driven through the real request path, not the helpers."""

from fastapi.testclient import TestClient

from panopticon.config import Settings
from panopticon.demo_app import create_app
from panopticon.security import MAX_UA

GOOD_JA4 = "t13d1516h2_8daaf6152771_e5627efa2ab1"


def client_with(settings, peer):
    app = create_app(settings=settings)
    return TestClient(app, client=peer), app.state.store


def test_client_cannot_forge_its_own_ja4():
    # The classic evasion: rotate a fake fingerprint per request to break
    # clustering. The peer is not a trusted proxy, so it must be discarded.
    settings = Settings(trusted_proxies="10.0.0.0/8")
    client, store = client_with(settings, ("203.0.113.9", 1234))
    client.get("/", headers={"x-panopticon-ja4": GOOD_JA4})
    assert store.recent(1)[0].ja4 is None


def test_edge_supplied_ja4_is_accepted():
    settings = Settings(trusted_proxies="10.0.0.0/8")
    client, store = client_with(settings, ("10.0.0.5", 1234))
    client.get("/", headers={"x-panopticon-ja4": GOOD_JA4})
    assert store.recent(1)[0].ja4 == GOOD_JA4


def test_malformed_edge_ja4_is_dropped():
    settings = Settings(trusted_proxies="10.0.0.0/8")
    client, store = client_with(settings, ("10.0.0.5", 1234))
    client.get("/", headers={"x-panopticon-ja4": "<script>alert(1)</script>"})
    assert store.recent(1)[0].ja4 is None


def test_user_agent_is_sanitised_and_bounded():
    client, store = client_with(Settings(), ("203.0.113.9", 1234))
    client.get("/", headers={"user-agent": "sneaky\x1b[31m" + "a" * 5000})
    ua = store.recent(1)[0].user_agent
    assert "\x1b" not in ua and len(ua) <= MAX_UA


def test_request_id_is_ours_not_the_clients():
    # A client-supplied correlation id could be reused to forge or confuse
    # records, so we always mint our own.
    client, store = client_with(Settings(), ("203.0.113.9", 1234))
    client.get("/", headers={"x-request-id": "attacker-chosen"})
    assert store.recent(1)[0].request_id != "attacker-chosen"


def test_pseudonymised_storage_hides_the_address():
    settings = Settings(pseudonymize_ips=True, pseudonym_salt="s3cr3t")
    client, store = client_with(settings, ("203.0.113.9", 1234))
    client.get("/")
    ev = store.recent(1)[0]
    assert ev.ip != "203.0.113.9" and ev.ip is not None


def test_api_schema_is_not_published_in_production():
    # The schema names the dashboard routes, so publishing it hands a scanner
    # the map of the privileged surface.
    prod = TestClient(create_app(settings=Settings(
        environment="production", dashboard_token="x", trusted_proxies="10.0.0.0/8")))
    for path in ("/openapi.json", "/docs", "/redoc"):
        assert prod.get(path).status_code == 404, path


def test_schema_stays_available_while_developing():
    dev = TestClient(create_app(settings=Settings(environment="development")))
    assert dev.get("/openapi.json").status_code == 200


def test_authentication_cannot_be_bypassed_by_reshaping_the_path():
    client, _ = client_with(Settings(dashboard_token="realtoken"), ("127.0.0.1", 1))
    variants = [
        "/panopticon/api/state", "//panopticon/api/state", "/panopticon//api/state",
        "/./panopticon/api/state", "/panopticon/../panopticon/api/state",
        "/PANOPTICON/api/state", "/panopticon/api/state/", "/panopticon%2fapi%2fstate",
        "/panopticon/api/./state", "/panopticon/api/state;x", "/panopticon/api/state?",
    ]
    for path in variants:
        response = client.get(path)
        assert response.status_code != 200 or "clusters" not in response.text, path


def test_token_is_only_accepted_in_the_authorization_header():
    client, _ = client_with(Settings(dashboard_token="realtoken"), ("127.0.0.1", 1))
    assert client.get("/panopticon/api/state?token=realtoken").status_code == 401
    assert client.get("/panopticon/api/state",
                      cookies={"Authorization": "Bearer realtoken"}).status_code == 401
    for header in ("X-Original-URL", "X-Rewrite-URL", "X-Forwarded-Host"):
        assert client.get("/panopticon/api/state",
                          headers={header: "/panopticon/api/state"}).status_code == 401
