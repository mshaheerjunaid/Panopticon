"""JA4 TLS client fingerprint.

Implemented from the FoxIO JA4 specification (technical_details/JA4.md), which
is BSD-3-Clause. JA4 is a fingerprint of the TLS ClientHello: the client cannot
easily change it without changing its TLS stack, so it stays constant across a
campaign's rotating addresses. This module is the reference implementation. The
edge (a Caddy plugin) computes the same value and forwards it as a header; this
code validates the algorithm and mirrors what the plugin does.

Format: <t|q|d><version><d|i><cipher count><ext count><alpn>_<cipher hash>_<ext hash>
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

# The 16 GREASE values, ignored wherever they appear.
_GREASE = {
    0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
    0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
}

_VERSION = {
    0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3",
    0x0002: "s2", 0xFEFF: "d1", 0xFEFD: "d2", 0xFEFC: "d3",
}


@dataclass
class ClientHello:
    version: int                # negotiated TLS version (from supported_versions or the record)
    sni: bool
    ciphers: list[str]          # 4-char hex, GREASE removed, original order
    extensions: list[str]       # 4-char hex, GREASE removed, includes 0000 and 0010
    sig_algs: list[str]         # 4-char hex, GREASE removed, original order
    alpn_first: bytes


def _sha12(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()[:12]


def _alnum(byte: int) -> bool:
    return 0x30 <= byte <= 0x39 or 0x41 <= byte <= 0x5A or 0x61 <= byte <= 0x7A


def _alpn_code(value: bytes) -> str:
    if not value:
        return "00"
    if _alnum(value[0]) and _alnum(value[-1]):
        return chr(value[0]) + chr(value[-1])
    h = value.hex()
    return h[0] + h[-1]


def ja4(hello: ClientHello, protocol: str = "t") -> str:
    ver = _VERSION.get(hello.version, "00")
    nc = min(len(hello.ciphers), 99)
    ne = min(len(hello.extensions), 99)
    a = f"{protocol}{ver}{'d' if hello.sni else 'i'}{nc:02d}{ne:02d}{_alpn_code(hello.alpn_first)}"

    b = _sha12(",".join(sorted(hello.ciphers))) if hello.ciphers else "000000000000"

    # The cipher and ALPN are already in the a section, so drop SNI (0000) and
    # ALPN (0010) here to keep this section stable across domains and ALPNs.
    ext = sorted(e for e in hello.extensions if e not in ("0000", "0010"))
    if not ext:
        c = "000000000000"
    else:
        s = ",".join(ext)
        if hello.sig_algs:
            s += "_" + ",".join(hello.sig_algs)
        c = _sha12(s)

    return f"{a}_{b}_{c}"


# --- ClientHello parsing (raw bytes to fields) ---

def _first_alpn(d: memoryview) -> bytes:
    if len(d) < 3:                          # 2-byte list length, then 1-byte item length
        return b""
    return bytes(d[3:3 + d[2]])


def _sig_algs(d: memoryview) -> list[str]:
    out = []
    for j in range(2, len(d), 2):           # 2-byte list length, then 2-byte entries
        v = int.from_bytes(d[j:j + 2], "big")
        if v not in _GREASE:
            out.append(f"{v:04x}")
    return out


def _supported_versions(d: memoryview) -> list[int]:
    out = []
    for j in range(1, len(d), 2):           # 1-byte list length, then 2-byte entries
        v = int.from_bytes(d[j:j + 2], "big")
        if v not in _GREASE:
            out.append(v)
    return out


def parse_client_hello(data: bytes) -> ClientHello:
    b = memoryview(data)
    i = 5 if b and b[0] == 0x16 else 0       # skip the TLS record header if present
    if len(b) <= i or b[i] != 0x01:
        raise ValueError("not a ClientHello")
    i += 4                                    # handshake type (1) + length (3)
    client_version = int.from_bytes(b[i:i + 2], "big")
    i += 2 + 32                               # version + random
    i += 1 + b[i]                             # session id
    cs_len = int.from_bytes(b[i:i + 2], "big")
    i += 2
    ciphers = []
    for j in range(i, i + cs_len, 2):
        v = int.from_bytes(b[j:j + 2], "big")
        if v not in _GREASE:
            ciphers.append(f"{v:04x}")
    i += cs_len
    i += 1 + b[i]                             # compression methods

    sni = False
    alpn_first = b""
    sig_algs: list[str] = []
    versions: list[int] = []
    extensions: list[str] = []
    if i + 2 <= len(b):
        end = i + 2 + int.from_bytes(b[i:i + 2], "big")
        i += 2
        while i + 4 <= end:
            etype = int.from_bytes(b[i:i + 2], "big")
            elen = int.from_bytes(b[i + 2:i + 4], "big")
            edata = b[i + 4:i + 4 + elen]
            i += 4 + elen
            if etype in _GREASE:
                continue
            extensions.append(f"{etype:04x}")
            if etype == 0x0000:
                sni = True
            elif etype == 0x0010:
                alpn_first = _first_alpn(edata)
            elif etype == 0x000D:
                sig_algs = _sig_algs(edata)
            elif etype == 0x002B:
                versions = _supported_versions(edata)

    version = max(versions) if versions else client_version
    return ClientHello(version, sni, ciphers, extensions, sig_algs, alpn_first)


def ja4_from_bytes(data: bytes, protocol: str = "t") -> str:
    return ja4(parse_client_hello(data), protocol)
