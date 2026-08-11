"""Interpretable risk score. Every signal adds points with a plain reason, so
the dashboard can always say why a source was flagged. Cluster membership is the
strongest signal; the rest are behavioural. The score is capped at 100.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from panopticon.cluster import Cluster
from panopticon.features import SourceProfile


@dataclass
class RiskScore:
    score: int
    reasons: list[str] = field(default_factory=list)


def score_source(
    profile: SourceProfile, *, in_cluster: bool = False, cluster_size: int = 0
) -> RiskScore:
    pts = 0
    reasons: list[str] = []

    def add(points: int, why: str) -> None:
        nonlocal pts
        pts += points
        reasons.append(f"+{points} {why}")

    if in_cluster:
        add(40, f"part of a coordinated cluster of {cluster_size} sources")
    if profile.is_hosting:
        add(15, "connecting from a hosting network rather than a residential ISP")
    if profile.count >= 10 and 0 < profile.mean_interarrival < 1.0:
        add(15, f"machine-speed cadence, {profile.mean_interarrival:.2f}s between requests")
    if profile.max_sequential_run >= 5:
        add(15, f"walking sequential ids, run of {profile.max_sequential_run}")
    if profile.error_ratio >= 0.5:
        add(10, f"high error rate at {profile.error_ratio:.0%}, consistent with probing")
    if profile.count >= 20 and profile.distinct_templates == 1:
        add(5, "hammering a single endpoint")

    return RiskScore(min(pts, 100), reasons)


def score_cluster(cluster: Cluster, members: list[SourceProfile]) -> RiskScore:
    """A cluster is as risky as its most risky member. Coordination and hosting
    concentration are already reflected through the members."""
    scored = [score_source(m, in_cluster=True, cluster_size=cluster.size) for m in members]
    # A cluster always has members, but score it defensively rather than assume:
    # an empty list would otherwise crash on the max below.
    top = max(scored, key=lambda s: s.score, default=RiskScore(0, []))
    reasons = list(top.reasons)
    if cluster.hosting_fraction >= 0.8:
        reasons.append(f"note: {cluster.hosting_fraction:.0%} of the cluster is on hosting networks")
    return RiskScore(top.score, reasons)
