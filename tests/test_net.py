"""Tests for client-IP resolution. The spoofing cases are the point of the file."""

import pytest

from panopticon.net import parse_networks, resolve_client_ip

# A typical single-proxy setup: Caddy sits on an internal address in front.
CADDY = "10.0.0.5"
TRUSTED = parse_networks("10.0.0.0/8, 192.168.0.0/16")
CLIENT = "203.0.113.9"


def r(peer, xff, trusted=TRUSTED):
    return resolve_client_ip(peer, xff, trusted)


# --- the security-critical cases ---

def test_spoofed_xff_prefix_is_ignored():
    # Attacker prepends a fake IP; Caddy still appends their real address.
    # We must return the real one, not the forged one.
    assert r(CADDY, f"1.2.3.4, {CLIENT}") == CLIENT


def test_spoofed_xff_claiming_a_trusted_range_is_ignored():
    # Attacker tries to look like an internal proxy. It sits left of the real
    # client in the chain, so the walk never reaches it.
    assert r(CADDY, f"10.9.9.9, {CLIENT}") == CLIENT


def test_untrusted_peer_means_xff_is_never_believed():
    # The request did not arrive via a trusted proxy, so XFF is unauthenticated
    # and we fall back to the socket peer.
    assert r("198.51.100.7", f"{CLIENT}") == "198.51.100.7"


def test_no_trusted_proxies_configured_ignores_xff():
    assert resolve_client_ip(CADDY, CLIENT, parse_networks("")) == CADDY


# --- ordinary correctness ---

def test_direct_connection_no_xff():
    assert r(CLIENT, None) == CLIENT


def test_single_trusted_proxy_returns_client():
    assert r(CADDY, CLIENT) == CLIENT


def test_two_trusted_proxies_are_both_peeled():
    # client -> edge Caddy (203.0.113.9 view) -> internal LB (192.168.1.2) -> app
    assert r("192.168.1.2", f"{CLIENT}, 10.0.0.5") == CLIENT


def test_all_hops_trusted_falls_back_to_peer():
    assert r(CADDY, "10.1.1.1, 10.2.2.2") == CADDY


# --- parsing robustness ---

@pytest.mark.parametrize(
    "peer,xff,expected",
    [
        (CADDY, f"  {CLIENT}  ", CLIENT),                 # whitespace
        (CADDY, f"{CLIENT}:51000", CLIENT),               # ipv4 with port
        ("10.0.0.5:443", CLIENT, CLIENT),                 # peer with port
        (CADDY, "[2001:db8::1]:443", "2001:db8::1"),      # bracketed ipv6 with port
        (CADDY, "2001:db8::1", "2001:db8::1"),            # bare ipv6
    ],
)
def test_parsing_variants(peer, xff, expected):
    assert r(peer, xff) == expected


def test_garbage_in_trusted_segment_breaks_the_chain_safely():
    # A non-IP where a trusted hop should be: we stop rather than trust past it.
    assert r(CADDY, f"{CLIENT}, not-an-ip") == CADDY


def test_unparseable_peer_returns_none():
    assert r("garbage", None) is None


def test_empty_xff_string_uses_peer():
    assert r(CLIENT, "") == CLIENT


def test_absurdly_long_forwarded_chain_is_capped():
    # The header is client-settable, so its length is attacker-controlled. Only
    # the rightmost hops can affect the result, so the walk stops early.
    from panopticon.net import MAX_FORWARDED_HOPS

    flood = ", ".join(["1.2.3.4"] * 5000) + f", {CLIENT}"
    assert r(CADDY, flood) == CLIENT
    assert MAX_FORWARDED_HOPS <= 64


def test_capping_does_not_change_ordinary_chains():
    assert r(CADDY, f"{CLIENT}, 10.0.0.9") == CLIENT
    assert r(CADDY, f"1.2.3.4, {CLIENT}") == CLIENT
