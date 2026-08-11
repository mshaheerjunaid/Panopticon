import pytest

from panopticon.ja4 import _alpn_code, _sha12, ja4_from_bytes, parse_client_hello
from tests.tls_build import (
    alpn_ext,
    build_client_hello,
    ext,
    sig_algs_ext,
    sni_ext,
    supported_versions_ext,
)

# Intermediate values quoted verbatim in the FoxIO JA4 spec.
SORTED_CIPHERS = "002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9"
SORTED_EXTS = "0005,000a,000b,000d,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01"
SIG_ALGS = "0403,0804,0401,0503,0805,0501,0806,0601"


def test_cipher_hash_matches_spec():
    assert _sha12(SORTED_CIPHERS) == "8daaf6152771"


def test_extension_hash_with_sigalgs_matches_spec():
    assert _sha12(f"{SORTED_EXTS}_{SIG_ALGS}") == "e5627efa2ab1"


def test_extension_hash_without_sigalgs_matches_spec():
    assert _sha12(SORTED_EXTS) == "6d807ffa2a79"


@pytest.mark.parametrize(
    "value,expected",
    [
        (b"h2", "h2"),
        (b"http/1.1", "h1"),
        (b"x", "xx"),
        (b"", "00"),
        (bytes([0xAB]), "ab"),
        (bytes([0x20]), "20"),
        (bytes([0xAB, 0xCD]), "ad"),
        (bytes([0x20, 0x61]), "21"),
        (bytes([0x30, 0xAB]), "3b"),
        (bytes([0x61, 0x20]), "60"),
        (bytes([0x30, 0x31, 0xAB, 0xCD]), "3d"),
        (bytes([0x30, 0xAB, 0xCD, 0x31]), "01"),
    ],
)
def test_alpn_code(value, expected):
    assert _alpn_code(value) == expected


def _spec_example_hello() -> bytes:
    # Reconstructs the 15 ciphers, 16 extensions and 8 signature algorithms from
    # the spec example, plus GREASE in the ciphers, extensions and versions to
    # prove GREASE is ignored. Expected JA4: t13d1516h2_8daaf6152771_e5627efa2ab1
    ciphers = [0x0A0A, 0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030,
               0xCCA9, 0xCCA8, 0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035]
    exts = [
        ext(0x001B),
        sni_ext(),                                   # 0000
        ext(0x0033),
        alpn_ext(b"h2"),                             # 0010
        ext(0x4469),
        ext(0x0017),
        ext(0x002D),
        sig_algs_ext(0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601),  # 000d
        ext(0x0005),
        ext(0x0023),
        ext(0x0012),
        supported_versions_ext(0x0A0A, 0x0304),      # 002b, GREASE + TLS 1.3
        ext(0xFF01),
        ext(0x000B),
        ext(0x000A),
        ext(0x0015),
        ext(0x0A0A),                                 # GREASE extension, must be ignored
    ]
    return build_client_hello(0x0303, ciphers, exts)


def test_full_ja4_matches_spec_example():
    assert ja4_from_bytes(_spec_example_hello()) == "t13d1516h2_8daaf6152771_e5627efa2ab1"


def test_parser_ignores_grease_and_reads_version_from_supported_versions():
    hello = parse_client_hello(_spec_example_hello())
    assert "0a0a" not in hello.ciphers and "0a0a" not in hello.extensions
    assert len(hello.ciphers) == 15
    assert len(hello.extensions) == 16          # SNI and ALPN counted, GREASE not
    assert hello.version == 0x0304              # highest non-GREASE supported version
    assert hello.sni is True
    assert hello.alpn_first == b"h2"
