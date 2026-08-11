"""The records the engine passes around: a geo result and a connection event."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field, fields
from datetime import UTC, datetime


@dataclass
class GeoResult:
    asn: int | None = None
    asn_org: str | None = None
    country: str | None = None
    city: str | None = None
    latitude: float | None = None
    longitude: float | None = None
    accuracy_radius_km: int | None = None
    connection_type: str | None = None      # cable/DSL, cellular, corporate, satellite
    confidence: str | None = None           # low / medium / high
    # Anonymity flags need a paid database. None means unknown, not false.
    is_hosting: bool | None = None
    is_vpn: bool | None = None
    is_proxy: bool | None = None
    is_tor: bool | None = None
    # True when the location is demonstration data rather than a real lookup.
    synthetic: bool = False

    @property
    def location_known(self) -> bool:
        return self.city is not None or (
            self.latitude is not None and self.longitude is not None
        )


@dataclass
class ConnectionEvent:
    ts: str                                  # ISO 8601 UTC
    request_id: str
    ip: str | None
    method: str
    path: str
    status: int | None = None
    user_agent: str | None = None
    header_order_hash: str | None = None
    ja4: str | None = None                   # set at the edge, absent in single-node builds
    geo: GeoResult = field(default_factory=GeoResult)

    def to_dict(self) -> dict:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), separators=(",", ":"))

    @classmethod
    def from_dict(cls, d: dict) -> ConnectionEvent:
        """Rebuild from stored data. Unknown fields are dropped rather than
        raising, so a record written by a different version still loads."""
        if not isinstance(d, dict):
            raise ValueError("event record is not an object")
        d = dict(d)
        raw_geo = d.pop("geo", None) or {}
        geo_fields = {f.name for f in fields(GeoResult)}
        geo = GeoResult(**{k: v for k, v in raw_geo.items() if k in geo_fields})
        own = {f.name for f in fields(cls)} - {"geo"}
        missing = {"ts", "request_id", "method", "path"} - d.keys()
        if missing:
            raise ValueError(f"event record missing {sorted(missing)}")
        return cls(geo=geo, **{k: v for k, v in d.items() if k in own})

    @classmethod
    def from_json(cls, s: str) -> ConnectionEvent:
        return cls.from_dict(json.loads(s))


def utcnow_iso() -> str:
    return datetime.now(UTC).isoformat()
