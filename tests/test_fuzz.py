"""Fuzzing the parts that read attacker-controlled bytes.

The ClientHello parser runs before TLS has validated anything, and the header
resolution paths run on every request. A crash in either is a denial of service,
so they are checked against random and malformed input rather than only against
well-formed examples.
"""

import random

import pytest

from panopticon.ja4 import ja4_from_bytes, parse_client_hello
from panopticon.net import parse_networks, resolve_client_ip
from panopticon.security import accept_ja4, clean

TRUSTED = parse_networks("10.0.0.0/8")


def test_client_hello_parser_survives_random_bytes():
    rng = random.Random(1)
    for _ in range(3000):
        data = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 128)))
        try:
            parse_client_hello(data)
        except Exception:
            continue                      # rejecting malformed input is correct
        # It parsed, so fingerprinting it must not fail either.
        assert isinstance(ja4_from_bytes(data), str)


def test_client_hello_parser_survives_truncation_of_a_valid_hello():
    from tests.tls_build import build_client_hello, sni_ext

    full = build_client_hello(0x0303, [0x1301, 0x1302], [sni_ext()])
    for cut in range(len(full)):
        try:
            parse_client_hello(full[:cut])
        except Exception:
            pass                          # any rejection is fine, a hang or crash is not


def test_client_hello_parser_survives_bit_flips():
    from tests.tls_build import alpn_ext, build_client_hello, sni_ext

    rng = random.Random(7)
    full = bytearray(build_client_hello(0x0303, [0x1301], [sni_ext(), alpn_ext(b"h2")]))
    for _ in range(2000):
        mutated = bytearray(full)
        mutated[rng.randrange(len(mutated))] ^= 1 << rng.randrange(8)
        try:
            parse_client_hello(bytes(mutated))
        except Exception:
            pass


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_header_paths_survive_random_text(seed):
    rng = random.Random(seed)
    alphabet = "0123456789.:,[]abcdef %\x00\x1b\n\r/\\'\"<>"
    for _ in range(2000):
        junk = "".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 60)))
        resolve_client_ip(junk, junk, TRUSTED)
        accept_ja4(junk, junk, TRUSTED)
        assert clean(junk, 64) is not None
