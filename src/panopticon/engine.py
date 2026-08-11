"""The analysis entrypoint. Reads the stored window, clusters the sources, and
attaches a risk score to every source and every cluster. This is what a
dashboard or an API layer calls.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from panopticon.cluster import Cluster, cluster_profiles
from panopticon.features import SourceProfile, extract_source_profiles
from panopticon.population import PopulationFinding, assess
from panopticon.scoring import RiskScore, score_cluster, score_source
from panopticon.store import EventStore


@dataclass
class ScoredSource:
    profile: SourceProfile
    score: RiskScore
    cluster_id: int          # -1 means not part of any cluster


@dataclass
class AssessedCluster:
    cluster: Cluster
    score: RiskScore


@dataclass
class AnalysisResult:
    sources: list[ScoredSource]
    clusters: list[AssessedCluster]
    # Independent of clustering, so it still reports when a campaign has made
    # every source look different so as not to be grouped.
    population: PopulationFinding = field(default_factory=PopulationFinding)

    @property
    def flagged(self) -> list[ScoredSource]:
        return sorted(
            (s for s in self.sources if s.score.score > 0),
            key=lambda s: s.score.score,
            reverse=True,
        )


def _shared_key(p: SourceProfile) -> tuple:
    return (p.ja4, p.header_order_hash, p.sequence_signature)


def _select(profiles: list[SourceProfile], keep: int, share: int = 5) -> list[SourceProfile]:
    """Choose which sources to cluster when the window is larger than the cap.

    Clustering cost grows with the square of the source count, so a cap is
    necessary. How the cap chooses is a security decision in its own right.

    Choosing the busiest sources was the first attempt and it was wrong. Volume is
    the one thing an attacker controls freely, and a campaign is deliberately
    quiet, so padding the window with noisier traffic pushed the real campaign out
    of the analysis entirely and it was never clustered.

    Choosing the largest groups was better but still monopolisable: one very large
    manufactured group could take the whole budget.

    So the budget is shared. Sources are grouped by the signals a campaign has in
    common, and each group contributes one member per round until the cap is
    reached. Every group is represented before any group gets a second share, so a
    small coordinated set survives alongside a large one. Filling the budget then
    requires manufacturing more distinct coordinated groups than the cap can hold,
    and each of those is itself detected.
    """
    groups: dict[tuple, list[SourceProfile]] = defaultdict(list)
    for p in profiles:
        groups[_shared_key(p)].append(p)
    for members in groups.values():
        members.sort(key=lambda p: p.count, reverse=True)

    # A group smaller than a cluster can never form one, so it should not compete
    # for budget with a group that can. Without this split, eight thousand
    # unrelated single sources consumed the window and left a real campaign of
    # sixty with five slots.
    clusterable = sorted((g for g in groups.values() if len(g) >= share), key=len, reverse=True)
    remainder = sorted((g for g in groups.values() if len(g) < share), key=len, reverse=True)

    chosen: list[SourceProfile] = []
    depth = 0
    # Each round hands every candidate group a cluster's worth, so one very large
    # manufactured group cannot take the whole budget from a smaller real one.
    while len(chosen) < keep and any(len(g) > depth for g in clusterable):
        for members in clusterable:
            if len(chosen) >= keep:
                break
            chosen.extend(members[depth:depth + share])
        depth += share

    # Whatever is left goes to the rest, which still counts towards the population
    # view and per-source scoring even though it cannot cluster.
    for members in remainder:
        if len(chosen) >= keep:
            break
        chosen.extend(members[: keep - len(chosen)])
    return chosen[:keep]


def analyze(
    store: EventStore,
    *,
    eps: float = 1.5,
    min_samples: int = 5,
    limit: int = 5000,
    max_sources: int = 5000,
) -> AnalysisResult:
    profiles = extract_source_profiles(store.recent(limit))

    # Population statistics are counting, so they cost little and are measured
    # across every source. Measuring them on the capped subset instead would let
    # the cap decide what the population looks like, and the whole point of this
    # layer is to see what the cap had to leave out.
    population = assess(profiles)

    if len(profiles) > max_sources:
        profiles = _select(profiles, max_sources, share=min_samples)
    result = cluster_profiles(profiles, eps=eps, min_samples=min_samples)

    # Pair each profile with its label by position, not by IP. The clusterer
    # returns one label per profile in order, so the index is the reliable join.
    # Keying by IP would be correct only while IPs happen to be unique, and two
    # sources with no resolvable address would share the key None and be merged.
    labels = list(result.labels)
    members: dict[int, list[SourceProfile]] = defaultdict(list)
    for cid, p in zip(labels, profiles, strict=False):
        members[cid].append(p)

    sources = []
    for cid, p in zip(labels, profiles, strict=False):
        in_cluster = cid != -1
        size = len(members[cid]) if in_cluster else 0
        sources.append(ScoredSource(p, score_source(p, in_cluster=in_cluster, cluster_size=size), cid))

    clusters = [
        AssessedCluster(c, score_cluster(c, members.get(c.cluster_id, []))) for c in result.clusters
    ]
    return AnalysisResult(sources, clusters, population)
