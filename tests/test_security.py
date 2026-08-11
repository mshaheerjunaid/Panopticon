import pytest

from panopticon.config import Settings
from panopticon.net import parse_networks
from panopticon.security import (
    accept_ja4,
    clean,
    from_trusted_edge,
    pseudonymize_ip,
    token_matches,
)

TRUSTED = parse_networks("10.0.0.0/8")
GOOD_JA4 = "t13d1516h2_8daaf6152771_e5627efa2ab1"


# --- JA4 must only be believed from the edge ---

def test_ja4_accepted_from_trusted_proxy():
    assert accept_ja4(GOOD_JA4, "10.0.0.5", TRUSTED) == GOOD_JA4


def test_ja4_from_untrusted_peer_is_dropped():
    # A client sending its own fingerprint header must not be believed.
    assert accept_ja4(GOOD_JA4, "203.0.113.9", TRUSTED) is None


def test_ja4_dropped_when_no_trusted_proxies_configured():
    assert accept_ja4(GOOD_JA4, "10.0.0.5", parse_networks("")) is None


@pytest.mark.parametrize("bad", ["a b", "x" * 200, "drop table;", "<script>", ""])
def test_malformed_ja4_is_rejected_even_from_the_edge(bad):
    assert accept_ja4(bad, "10.0.0.5", TRUSTED) is None


def test_from_trusted_edge_handles_garbage_peer():
    assert from_trusted_edge("not-an-ip", TRUSTED) is False
    assert from_trusted_edge(None, TRUSTED) is False


# --- stored fields are bounded and stripped ---

def test_clean_strips_control_characters():
    assert clean("GET /x\r\nInjected: line", 512) == "GET /xInjected: line"
    assert clean("esc\x1b[31mred", 512) == "esc[31mred"


def test_clean_truncates_and_passes_none():
    assert len(clean("a" * 5000, 512)) == 512
    assert clean(None, 512) is None


# --- dashboard auth ---

def test_token_comparison():
    assert token_matches("secret", "secret") is True
    assert token_matches("wrong", "secret") is False
    assert token_matches("anything", "") is False      # empty expected means closed
    assert token_matches(None, "secret") is False


# --- pseudonymisation ---

def test_pseudonymize_is_stable_salted_and_not_the_input():
    a = pseudonymize_ip("203.0.113.9", "salt1")
    assert a == pseudonymize_ip("203.0.113.9", "salt1")
    assert a != pseudonymize_ip("203.0.113.9", "salt2")
    assert "203.0.113.9" not in a


# --- production safety checks ---

def test_production_rejects_pseudonymisation_without_salt():
    with pytest.raises(ValueError):
        Settings(environment="production", pseudonymize_ips=True, pseudonym_salt="").check()


def test_production_requires_dashboard_token_when_deployed_behind_a_proxy():
    with pytest.raises(ValueError):
        Settings(environment="production", trusted_proxies="10.0.0.0/8").check()


def test_development_is_not_blocked():
    Settings(environment="development", pseudonymize_ips=True).check()


# --- display safety for the operator console ---

def test_bidi_and_invisible_characters_are_stripped():
    # The console shows attacker-supplied text to an operator who makes decisions
    # from it. A bidi override can make a string render as something else, which
    # is the Trojan Source trick aimed at a dashboard rather than a code review.
    assert "\u202e" not in clean("curl/8.0\u202e nwonknu", 512)
    assert "\u200b" not in clean("ev\u200bil", 512)
    assert "\ufeff" not in clean("a\ufeffb", 512)
    assert "\u2066" not in clean("a\u2066b", 512)
    assert "\u009b" not in clean("a\u009bb", 512)


def test_ordinary_and_non_latin_text_is_preserved():
    # Stripping display controls must not damage legitimate international text.
    assert clean("Mozilla/5.0 (Windows NT 10.0) Chrome/126", 512) == \
        "Mozilla/5.0 (Windows NT 10.0) Chrome/126"
    assert clean("مرحبا 你好 Привет", 512) == "مرحبا 你好 Привет"
