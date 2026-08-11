"""Security primitives used across the ingestion and dashboard paths.

Two rules drive this module. Anything the client can set is untrusted until a
proxy we trust vouches for it, and anything we store gets bounded and stripped
of control characters first, so a hostile field cannot bloat memory, forge a log
line, or smuggle escape sequences into a terminal.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from ipaddress import ip_address

from panopticon.net import IPNetwork

MAX_PATH = 512
MAX_UA = 512
MAX_JA4 = 128

# Control characters, including newline and the ANSI escape introducer, plus the
# Unicode characters that change how text is displayed without being visible.
# The second group matters here specifically: an operator reads attacker-supplied
# user agents in the console and makes decisions from them, and a bidi override
# can make a string render as something other than what it is. That is the
# Trojan Source trick pointed at a security dashboard.
_CONTROL = re.compile(
    "[\x00-\x1f\x7f"        # C0 controls and delete
    "\u0080-\u009f"          # C1 controls
    "\u00ad"                  # soft hyphen
    "\u200b-\u200f"          # zero width and directional marks
    "\u202a-\u202e"          # bidi embedding and override
    "\u2060-\u2064"          # invisible operators
    "\u2066-\u2069"          # bidi isolates
    "\ufeff"                  # zero width no-break space
    "]"
)
# JA4 is a fixed alphabet, so anything else is rejected outright. Built from the
# constant rather than repeating the number, so the two cannot drift apart.
_JA4_OK = re.compile(rf"\A[a-z0-9_]{{1,{MAX_JA4}}}\Z")


def clean_text(value: str, limit: int) -> str:
    """Strip control characters and truncate."""
    return _CONTROL.sub("", value)[:limit]


def clean(value: str | None, limit: int) -> str | None:
    """As clean_text, but None passes through for optional headers."""
    return None if value is None else clean_text(value, limit)


def from_trusted_edge(peer: str | None, trusted: tuple[IPNetwork, ...]) -> bool:
    """True only if the socket peer is a proxy we configured as trusted."""
    if not trusted or not peer:
        return False
    try:
        ip = ip_address(peer.split("%")[0])
    except ValueError:
        return False
    return any(ip in net for net in trusted)


def accept_ja4(value: str | None, peer: str | None, trusted: tuple[IPNetwork, ...]) -> str | None:
    """JA4 is computed at the edge and forwarded over the internal hop. A client
    can send the same header, so we only believe it from a trusted proxy, and we
    validate the shape even then."""
    if not value or not from_trusted_edge(peer, trusted):
        return None
    v = value.strip().lower()
    return v if _JA4_OK.match(v) else None


def token_matches(supplied: str | None, expected: str) -> bool:
    """Constant-time comparison. An empty expected token means access is off."""
    if not expected or not supplied:
        return False
    return hmac.compare_digest(supplied, expected)


def pseudonymize_ip(ip: str, salt: str) -> str:
    """Keyed hash of an address, for deployments that must not retain raw IPs.
    Without a salt this would be trivially reversible, since the address space is
    small enough to brute force."""
    return hashlib.blake2b(ip.encode(), key=salt.encode(), digest_size=8).hexdigest()
