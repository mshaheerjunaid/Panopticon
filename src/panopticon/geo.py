"""Geo enrichment. Degrades to empty rather than raising, and never runs on the
request hot path with a network provider (the free path here is local and fast).

Readers are injected so the field mapping is testable without a database file.
The factory opens real maxminddb readers from the configured paths.
"""

from __future__ import annotations

import hashlib
import logging
from typing import Protocol

from panopticon.models import GeoResult

log = logging.getLogger("panopticon.geo")

# How much to trust a city-level location given the network type.
_CONNECTION_CONFIDENCE = {
    "cellular": "low",
    "satellite": "low",
    "dialup": "medium",
    "corporate": "medium",
    "cable/dsl": "high",
}


def derive_confidence(connection_type: str | None, accuracy_radius_km: int | None) -> str | None:
    if connection_type:
        c = _CONNECTION_CONFIDENCE.get(connection_type.lower())
        if c:
            return c
    if accuracy_radius_km is None:
        return None
    if accuracy_radius_km <= 20:
        return "high"
    if accuracy_radius_km <= 100:
        return "medium"
    return "low"


class Reader(Protocol):
    def get(self, ip: str) -> dict | None: ...


class GeoProvider(Protocol):
    def lookup(self, ip: str) -> GeoResult: ...


class NullGeoProvider:
    """Location off, or no database present."""

    def lookup(self, ip: str) -> GeoResult:
        return GeoResult()


class DemoGeoProvider:
    """Deterministic pseudo-locations so the map can be demonstrated without a
    licensed database. Every result is marked synthetic, and the interface says
    so wherever it appears. Never use this for real analysis."""

    _CITIES = [
        ("Karachi", "Pakistan", 24.86, 67.01, "cellular"),
        ("Frankfurt", "Germany", 50.11, 8.68, None),
        ("Singapore", "Singapore", 1.35, 103.82, None),
        ("Sao Paulo", "Brazil", -23.55, -46.63, "cable/DSL"),
        ("Lagos", "Nigeria", 6.52, 3.38, "cellular"),
        ("Amsterdam", "Netherlands", 52.37, 4.90, None),
        ("Toronto", "Canada", 43.65, -79.38, "cable/DSL"),
        ("Sydney", "Australia", -33.87, 151.21, "cable/DSL"),
        ("Mumbai", "India", 19.08, 72.88, "cellular"),
        ("London", "United Kingdom", 51.51, -0.13, "cable/DSL"),
    ]

    # Two kinds of network, so the demonstration shows the distinction the tool
    # actually cares about: hosting providers against residential lines.
    _HOSTING = [(200000, "CheapCloud LLC"), (14061, "DigitalOcean"), (16509, "AWS EC2")]
    _RESIDENTIAL = [(45609, "Bharti Airtel"), (5607, "Sky Broadband"), (7922, "Comcast Cable")]

    def lookup(self, ip: str) -> GeoResult:
        seed = int(hashlib.blake2b(ip.encode(), digest_size=4).hexdigest(), 16)
        city, country, lat, lon, conn = self._CITIES[seed % len(self._CITIES)]
        radius = 20 + (seed >> 8) % 180
        # The simulated campaign uses 185.199.x, which stands in for hosting space.
        hosting = ip.startswith("185.199.")
        asn, org = (self._HOSTING if hosting else self._RESIDENTIAL)[seed % 3]
        if hosting:
            conn = None
        return GeoResult(
            asn=asn, asn_org=org, is_hosting=hosting,
            country=country, city=city,
            latitude=round(lat + ((seed >> 16) % 100 - 50) / 100, 3),
            longitude=round(lon + ((seed >> 20) % 100 - 50) / 100, 3),
            accuracy_radius_km=radius, connection_type=conn,
            confidence=derive_confidence(conn, radius), synthetic=True,
        )


class MaxMindGeoProvider:
    """Fills a GeoResult from GeoLite2/GeoIP2 readers. A missing reader just
    leaves those fields blank."""

    def __init__(self, city=None, asn=None, connection_type=None, anonymous=None):
        self._city = city
        self._asn = asn
        self._conn = connection_type
        self._anon = anonymous

    def lookup(self, ip: str) -> GeoResult:
        g = GeoResult()
        try:
            self._fill_asn(g, ip)
            self._fill_city(g, ip)
            self._fill_connection(g, ip)
            self._fill_anonymous(g, ip)
        except Exception as e:                 # a lookup must never break a request
            log.warning("geo lookup failed for %s: %s", ip, e)
        g.confidence = derive_confidence(g.connection_type, g.accuracy_radius_km)
        return g

    def _fill_asn(self, g: GeoResult, ip: str) -> None:
        rec = self._asn.get(ip) if self._asn else None
        if rec:
            g.asn = rec.get("autonomous_system_number")
            g.asn_org = rec.get("autonomous_system_organization")

    def _fill_city(self, g: GeoResult, ip: str) -> None:
        rec = self._city.get(ip) if self._city else None
        if not rec:
            return
        g.country = (rec.get("country") or {}).get("names", {}).get("en")
        g.city = (rec.get("city") or {}).get("names", {}).get("en")
        loc = rec.get("location") or {}
        g.latitude = loc.get("latitude")
        g.longitude = loc.get("longitude")
        g.accuracy_radius_km = loc.get("accuracy_radius")

    def _fill_connection(self, g: GeoResult, ip: str) -> None:
        rec = self._conn.get(ip) if self._conn else None
        if rec:
            g.connection_type = rec.get("connection_type")

    def _fill_anonymous(self, g: GeoResult, ip: str) -> None:
        rec = self._anon.get(ip) if self._anon else None
        if rec:
            g.is_hosting = bool(rec.get("is_hosting_provider"))
            g.is_vpn = bool(rec.get("is_anonymous_vpn"))
            g.is_proxy = bool(rec.get("is_public_proxy"))
            g.is_tor = bool(rec.get("is_tor_exit_node"))


def build_geo_provider(settings) -> GeoProvider:
    """MaxMind provider if any database path is set and openable, else Null.
    The maxminddb import is lazy so the base install does not require it."""
    paths = {k: v for k, v in (getattr(settings, "geo_paths", {}) or {}).items() if v}
    if not paths:
        return DemoGeoProvider() if getattr(settings, "demo_geo", False) else NullGeoProvider()
    try:
        import maxminddb
    except ImportError:
        log.warning("geo paths set but maxminddb is not installed; location disabled")
        return NullGeoProvider()
    readers = {}
    for role, path in paths.items():
        try:
            readers[role] = maxminddb.open_database(path)
        except Exception as e:
            log.warning("could not open %s database at %s: %s", role, path, e)
    if not readers:
        return NullGeoProvider()
    return MaxMindGeoProvider(
        city=readers.get("city"),
        asn=readers.get("asn"),
        connection_type=readers.get("connection_type"),
        anonymous=readers.get("anonymous"),
    )
