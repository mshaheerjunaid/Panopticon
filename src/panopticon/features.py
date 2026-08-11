"""Turn a window of connection events into per-source behavioural profiles.

The IP is deliberately not a feature. It is the thing we are trying to cluster,
so a campaign that rotates its address still lands on the same profile. The user
agent is kept for display but not used for clustering, since it is the easiest
signal for an attacker to randomise.
"""

from __future__ import annotations

import hashlib
import re
import statistics
from dataclasses import dataclass
from datetime import datetime

from panopticon.models import ConnectionEvent

# A path segment that is all digits or a long hex id gets templated, so that
# /item/1 and /item/2 count as the same route.
_ID_SEGMENT = re.compile(r"^(\d+|[0-9a-fA-F]{8,})$")


def normalize_path(path: str) -> str:
    return "/".join("{id}" if _ID_SEGMENT.match(seg) else seg for seg in path.split("/"))


def _epoch(ts: str) -> float:
    return datetime.fromisoformat(ts).timestamp()


def _sequence_signature(templates: list[str]) -> str:
    ordered_unique = list(dict.fromkeys(templates))
    return hashlib.sha256(">".join(ordered_unique).encode()).hexdigest()[:12]


def _path_ids(paths: list[str]) -> list[int]:
    """First numeric id in each path, in order. Used to spot enumeration."""
    ids = []
    for p in paths:
        for seg in p.split("/"):
            if seg.isdigit():
                ids.append(int(seg))
                break
    return ids


def _longest_consecutive(ids: list[int]) -> int:
    if not ids:
        return 0
    best = run = 1
    for a, b in zip(ids, ids[1:], strict=False):
        run = run + 1 if b == a + 1 else 1
        best = max(best, run)
    return best


@dataclass
class SourceProfile:
    ip: str
    count: int
    span_s: float
    mean_interarrival: float
    std_interarrival: float
    error_ratio: float
    distinct_templates: int
    max_sequential_run: int
    distinct_ids: int
    sequence_signature: str
    header_order_hash: str | None
    ja4: str | None
    asn: int | None
    asn_org: str | None
    connection_type: str | None
    is_hosting: bool | None
    user_agent: str | None          # display only, not a clustering feature
    # Display only. Location never influences clustering, since it is an estimate.
    city: str | None = None
    country: str | None = None
    latitude: float | None = None
    longitude: float | None = None
    confidence: str | None = None
    synthetic_geo: bool = False


def extract_source_profiles(events: list[ConnectionEvent]) -> list[SourceProfile]:
    by_ip: dict[str, list[ConnectionEvent]] = {}
    for e in events:
        if e.ip:
            by_ip.setdefault(e.ip, []).append(e)

    profiles = []
    for ip, evs in by_ip.items():
        evs.sort(key=lambda e: e.ts)
        times = [_epoch(e.ts) for e in evs]
        gaps = [b - a for a, b in zip(times, times[1:], strict=False)]
        templates = [normalize_path(e.path) for e in evs]
        ids = _path_ids([e.path for e in evs])
        errors = sum(1 for e in evs if (e.status or 0) >= 400)
        head = evs[0]
        profiles.append(
            SourceProfile(
                ip=ip,
                count=len(evs),
                span_s=times[-1] - times[0],
                mean_interarrival=statistics.fmean(gaps) if gaps else 0.0,
                std_interarrival=statistics.pstdev(gaps) if len(gaps) > 1 else 0.0,
                error_ratio=errors / len(evs),
                distinct_templates=len(set(templates)),
                max_sequential_run=_longest_consecutive(ids),
                distinct_ids=len(set(ids)),
                sequence_signature=_sequence_signature(templates),
                header_order_hash=head.header_order_hash,
                ja4=head.ja4,
                asn=head.geo.asn,
                asn_org=head.geo.asn_org,
                connection_type=head.geo.connection_type,
                is_hosting=head.geo.is_hosting,
                user_agent=head.user_agent,
                city=head.geo.city,
                country=head.geo.country,
                latitude=head.geo.latitude,
                longitude=head.geo.longitude,
                confidence=head.geo.confidence,
                synthetic_geo=head.geo.synthetic,
            )
        )
    return profiles
