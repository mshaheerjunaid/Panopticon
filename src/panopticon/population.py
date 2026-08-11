"""Population-level detection, for the campaign that defeats clustering.

Clustering compares sources to each other, so an attacker who varies fingerprint,
cadence, sequence and network for every source is never grouped. That evasion has
a cost they cannot avoid: it makes the population itself impossible.

Real traffic shares fingerprints heavily. There are only so many browser builds,
so a hundred visitors present a handful of distinct TLS fingerprints between
them. A campaign that randomises to avoid clustering pushes that ratio towards
one fingerprint per source, which no genuine population produces. The same holds
for header ordering and request sequences.

So the attacker is caught either way: be similar and be clustered, or be unique
and be visible here. These checks need no learned baseline, because the ratios
have meaning on their own, which also means there is no cold start.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from panopticon.features import SourceProfile

# Below this many sources the ratios are noise, since a handful of visitors can
# legitimately be entirely distinct.
MIN_SOURCES = 20


@dataclass
class PopulationSnapshot:
    sources: int
    requests: int
    unique_ja4_ratio: float | None          # None when no fingerprints were captured
    unique_header_ratio: float
    unique_sequence_ratio: float
    hosting_fraction: float
    single_request_ratio: float
    top_route_share: float


@dataclass
class PopulationFinding:
    score: int = 0
    reasons: list[str] = field(default_factory=list)
    snapshot: PopulationSnapshot | None = None


def _ratio(values: list, total: int) -> float:
    present = [v for v in values if v is not None]
    return len(set(present)) / total if present and total else 0.0


def summarize(profiles: list[SourceProfile]) -> PopulationSnapshot:
    n = len(profiles)
    if not n:
        return PopulationSnapshot(0, 0, None, 0.0, 0.0, 0.0, 0.0, 0.0)

    ja4s = [p.ja4 for p in profiles if p.ja4]
    routes: dict[str, int] = {}
    for p in profiles:
        routes[p.sequence_signature] = routes.get(p.sequence_signature, 0) + p.count
    requests = sum(p.count for p in profiles)

    return PopulationSnapshot(
        sources=n,
        requests=requests,
        unique_ja4_ratio=(len(set(ja4s)) / len(ja4s)) if ja4s else None,
        unique_header_ratio=_ratio([p.header_order_hash for p in profiles], n),
        unique_sequence_ratio=_ratio([p.sequence_signature for p in profiles], n),
        hosting_fraction=sum(1 for p in profiles if p.is_hosting) / n,
        single_request_ratio=sum(1 for p in profiles if p.count == 1) / n,
        top_route_share=(max(routes.values()) / requests) if requests else 0.0,
    )


def assess(profiles: list[SourceProfile]) -> PopulationFinding:
    """Score the population as a whole. Independent of clustering, so it still
    reports when every source has been made to look different."""
    snap = summarize(profiles)
    if snap.sources < MIN_SOURCES:
        return PopulationFinding(0, [], snap)

    points = 0
    reasons: list[str] = []

    def add(n: int, why: str) -> None:
        nonlocal points
        points += n
        reasons.append(f"+{n} {why}")

    # The strongest of these. Genuine visitors share TLS stacks, so a population
    # where most sources present their own fingerprint is not a real audience.
    if snap.unique_ja4_ratio is not None and snap.unique_ja4_ratio > 0.5:
        add(35, f"{snap.unique_ja4_ratio:.0%} of sources have a distinct TLS fingerprint, "
                f"far beyond what real browser populations produce")

    if snap.unique_header_ratio > 0.9:
        add(25, f"{snap.unique_header_ratio:.0%} of sources send a distinct header ordering, "
                f"consistent with per-source randomisation")

    if snap.unique_sequence_ratio > 0.9:
        add(20, f"{snap.unique_sequence_ratio:.0%} of sources walk a distinct route sequence")

    if snap.hosting_fraction > 0.7:
        add(15, f"{snap.hosting_fraction:.0%} of sources are on hosting networks")

    if snap.single_request_ratio > 0.9:
        add(10, f"{snap.single_request_ratio:.0%} of sources sent exactly one request, "
                f"which spreads work thinly across many addresses")

    # The checks above catch a campaign that made itself too varied. A large
    # population can be impossible in the other direction as well: thousands of
    # separate visitors do not all walk one identical path through a site. Both
    # ends are unreachable for a real audience.
    if snap.sources >= 1000 and snap.top_route_share > 0.95:
        add(30, f"{snap.sources} sources and {snap.top_route_share:.0%} of requests "
                f"follow a single route, which an audience of that size does not do")
    elif snap.top_route_share > 0.8:
        add(10, f"{snap.top_route_share:.0%} of all requests follow one route")

    if snap.sources >= 1000 and 0 < snap.unique_sequence_ratio < 0.01:
        add(20, f"{snap.sources} sources share only "
                f"{round(snap.unique_sequence_ratio * snap.sources)} distinct behaviours "
                f"between them")

    return PopulationFinding(min(points, 100), reasons, snap)
