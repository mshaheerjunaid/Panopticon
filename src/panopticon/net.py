"""Resolve the true client IP behind a proxy, without trusting a spoofable header.

X-Forwarded-For is set by the client, so reading it naively lets an attacker
forge any address (to dodge a ban or frame someone else). The safe rule: only
believe XFF hops that a proxy we actually trust handed us. We walk the chain
from our side outward, peel off trusted proxies, and take the first address that
is not one of ours. If the connection did not come through a trusted proxy, we
ignore XFF entirely and use the socket peer.
"""

from __future__ import annotations

from ipaddress import (
    IPv4Address,
    IPv4Network,
    IPv6Address,
    IPv6Network,
    ip_address,
    ip_network,
)

IPAddress = IPv4Address | IPv6Address
IPNetwork = IPv4Network | IPv6Network


def parse_networks(csv: str) -> tuple[IPNetwork, ...]:
    """Parse a comma-separated list of CIDRs. Empty string means trust none."""
    nets = []
    for part in csv.split(","):
        part = part.strip()
        if part:
            nets.append(ip_network(part, strict=False))
    return tuple(nets)


def _parse_ip(raw: str) -> IPAddress | None:
    """Best-effort parse of one chain entry. Strips brackets and any :port."""
    s = raw.strip()
    if not s:
        return None
    if s.startswith("["):                 # [2001:db8::1] or [2001:db8::1]:443
        host = s[1:].split("]", 1)[0]
    elif s.count(":") == 1:               # ipv4:port
        host = s.rsplit(":", 1)[0]
    else:                                 # bare ipv4 or bare ipv6
        host = s
    try:
        return ip_address(host)
    except ValueError:
        return None


# A forwarded chain is written by proxies, and real deployments have a handful of
# hops. The header is client-settable, so the length is attacker-controlled too:
# without a limit, every request makes us parse as many addresses as fit in the
# header. The server caps header size, but relying on someone else's limit is not
# a defence, so the walk stops here.
MAX_FORWARDED_HOPS = 32


def resolve_client_ip(
    peer: str | None,
    xff: str | None,
    trusted: tuple[IPNetwork, ...],
) -> str | None:
    """Return the client IP, or None if the socket peer is unparseable.

    peer     the immediate socket address (request.client.host)
    xff      the raw X-Forwarded-For header, or None
    trusted  CIDRs of proxies allowed to set XFF
    """
    peer_ip = _parse_ip(peer or "")

    # No trusted proxies, or nothing forwarded: the peer is the only honest datum.
    if not trusted or not xff:
        return str(peer_ip) if peer_ip else None

    def is_trusted(ip: IPAddress | None) -> bool:
        return ip is not None and any(ip in n for n in trusted)

    # Only the rightmost hops can matter, since the walk runs from our side
    # outward and stops at the first address we did not vouch for.
    hops = xff.split(",")[-MAX_FORWARDED_HOPS:]
    chain = [_parse_ip(p) for p in hops] + [peer_ip]
    for ip in reversed(chain):
        if ip is None:            # a gap in the trusted segment breaks the chain
            break
        if is_trusted(ip):        # one of ours, keep peeling
            continue
        return str(ip)            # first address we did not vouch for = the client

    # Whole chain was trusted (or broke): fall back to the peer.
    return str(peer_ip) if peer_ip else None
