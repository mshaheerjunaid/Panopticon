"""Cluster source profiles so a coordinated group collapses into one entity.

We cluster on the signals a campaign shares across its rotating addresses: the
header-order and TLS fingerprints, the network (ASN and connection type), the
request sequence, and the request cadence. Different categorical values push
sources apart hard; shared ones let a group land on the same point even when the
addresses differ. A cluster needs at least `min_samples` members, which encodes
the whole idea: coordination means many sources behaving as one.
"""

from __future__ import annotations

import hashlib
import math
from collections import Counter
from dataclasses import dataclass

import numpy as np
from sklearn import config_context
from sklearn.cluster import DBSCAN
from sklearn.preprocessing import StandardScaler

from panopticon.features import SourceProfile

_NUMERIC = ("count_log", "mean_interarrival", "std_interarrival", "span_s", "error_ratio", "distinct_templates")
_CATEGORICAL = ("header_order_hash", "ja4", "asn", "connection_type", "sequence_signature")
_NONE = "<none>"

# One-hot encoding adds a column per distinct value, and two of these features
# (header order and request sequence) are chosen by the client. Uncapped, a
# campaign that randomises them per source turns a 5000 source window into a
# 5000 x 15000 matrix: over a gigabyte and several seconds of work, triggered
# whenever an operator opens the console.
#
# So values shared by more than one source get an exact column, since those are
# the only ones that can group anything, and the rest are hashed across a small
# fixed set of buckets. Hashing matters: putting every rare value in one shared
# column would make two sources that are each unique look identical, which is the
# opposite of the truth and clusters ordinary users together.
MAX_CATEGORY_VALUES = 64
RARE_BUCKETS = 64

# Distance computation is chunked, and the default budget is a gigabyte, which
# showed up as an 855 MB spike on a 5000 source window. Two analyses at once
# would exhaust a small server. A smaller budget uses more chunks and costs a
# little time, which is the right trade for a service that must stay up.
WORKING_MEMORY_MB = 64


def _numeric_row(p: SourceProfile) -> list[float]:
    return [
        math.log1p(p.count),
        p.mean_interarrival,
        p.std_interarrival,
        p.span_s,
        p.error_ratio,
        float(p.distinct_templates),
    ]


def _bucket(value: str) -> int:
    """Spread a rare value over the reserved buckets, so two different rare
    values usually stay apart instead of looking like a match."""
    return int(hashlib.blake2b(value.encode(), digest_size=4).hexdigest(), 16) % RARE_BUCKETS


def _cat(p: SourceProfile, name: str) -> str:
    v = getattr(p, name)
    return _NONE if v is None else str(v)


def build_feature_matrix(profiles: list[SourceProfile], weight: float = 1.0):
    """Standardised numeric features plus weighted one-hot categoricals."""
    num = np.array([_numeric_row(p) for p in profiles], dtype=float)
    num = StandardScaler().fit_transform(num) if len(profiles) > 1 else num * 0.0

    names = list(_NUMERIC)
    blocks = [num]
    for name in _CATEGORICAL:
        counts = Counter(_cat(p, name) for p in profiles)
        shared = sorted(v for v, n in counts.most_common(MAX_CATEGORY_VALUES) if n > 1)
        index = {v: i for i, v in enumerate(shared)}
        width = len(shared) + RARE_BUCKETS
        onehot = np.zeros((len(profiles), width))
        for row, p in enumerate(profiles):
            value = _cat(p, name)
            col = index.get(value)
            if col is None:
                col = len(shared) + _bucket(value)
            onehot[row, col] = weight
        blocks.append(onehot)
        names += [f"{name}={v}" for v in shared]
        names += [f"{name}~rare{i}" for i in range(RARE_BUCKETS)]
    return np.hstack(blocks), names


@dataclass
class Cluster:
    cluster_id: int
    member_ips: list[str]
    size: int
    shared: dict            # categorical name -> value, only where all members agree
    hosting_fraction: float
    asn_breakdown: dict
    sample_sequence: str


@dataclass
class ClusterResult:
    labels: list[int]       # aligned to the input profiles, -1 means noise
    clusters: list[Cluster]

    def largest(self) -> Cluster | None:
        return max(self.clusters, key=lambda c: c.size, default=None)


def _summarize(cid: int, members: list[SourceProfile]) -> Cluster:
    shared = {}
    for name in _CATEGORICAL:
        values = {getattr(m, name) for m in members}
        if len(values) == 1 and (only := next(iter(values))) is not None:
            shared[name] = only

    asn_breakdown: dict[str, int] = {}
    for m in members:
        key = m.asn_org or (str(m.asn) if m.asn is not None else "unknown")
        asn_breakdown[key] = asn_breakdown.get(key, 0) + 1

    hosting = sum(1 for m in members if m.is_hosting)
    return Cluster(
        cluster_id=cid,
        member_ips=[m.ip for m in members],
        size=len(members),
        shared=shared,
        hosting_fraction=hosting / len(members),
        asn_breakdown=asn_breakdown,
        sample_sequence=members[0].sequence_signature,
    )


def cluster_profiles(
    profiles: list[SourceProfile],
    eps: float = 1.5,
    min_samples: int = 5,
    weight: float = 1.0,
) -> ClusterResult:
    if not profiles:
        return ClusterResult([], [])
    X, _ = build_feature_matrix(profiles, weight)

    # A uniform campaign produces many sources with identical features, and every
    # one of them sits within eps of every other, so the neighbourhood graph grows
    # with the square of the count: 6000 identical sources cost about 930 MB.
    # Collapsing repeated rows and weighting them by how often they occur is exact
    # rather than approximate, because identical points always receive the same
    # label, and the weight preserves the density that min_samples measures.
    rows, inverse, counts = np.unique(X, axis=0, return_inverse=True, return_counts=True)
    with config_context(working_memory=WORKING_MEMORY_MB):
        unique_labels = DBSCAN(eps=eps, min_samples=min_samples).fit(
            rows, sample_weight=counts
        ).labels_
    labels = unique_labels[inverse.ravel()]
    clusters = [
        _summarize(int(cid), [p for p, lab in zip(profiles, labels, strict=False) if lab == cid])
        for cid in sorted(set(labels) - {-1})
    ]
    return ClusterResult(labels.tolist(), clusters)
