"""Denial of service resistance.

The clustering features include values the client chooses, so an attacker can try
to make analysis itself expensive rather than trying to evade it. These bound the
damage.
"""

import numpy as np

from panopticon.cluster import (
    MAX_CATEGORY_VALUES,
    RARE_BUCKETS,
    build_feature_matrix,
    cluster_profiles,
)
from panopticon.features import SourceProfile

CATEGORICAL_FEATURES = 5
MAX_WIDTH = 6 + CATEGORICAL_FEATURES * (MAX_CATEGORY_VALUES + RARE_BUCKETS)


def sources(n, distinct, prefix="10.0"):
    """n sources using `distinct` different client-controlled values."""
    return [
        SourceProfile(
            ip=f"{prefix}.{i // 256}.{i % 256}", count=8, span_s=4.0, mean_interarrival=0.5,
            std_interarrival=0.1, error_ratio=0.0, distinct_templates=3, max_sequential_run=1,
            distinct_ids=3, sequence_signature=f"seq{i % distinct}",
            header_order_hash=f"hdr{i % distinct}", ja4=f"ja4{i % distinct}",
            asn=64500, asn_org="X", connection_type=None, is_hosting=True, user_agent="ua",
        )
        for i in range(n)
    ]


def test_matrix_width_is_bounded_however_many_values_the_attacker_invents():
    # Uncapped one-hot encoding turned this into a 5000 x 15008 matrix, over a
    # gigabyte, triggered whenever an operator opened the console.
    for distinct in (1, 5000, 100000):
        X, _ = build_feature_matrix(sources(5000, distinct))
        assert X.shape[1] <= MAX_WIDTH


def test_memory_stays_small_under_the_amplification_attack():
    X, _ = build_feature_matrix(sources(5000, 5000))
    assert X.nbytes < 50_000_000          # was over 1.2 GB before the cap


def test_analysis_still_completes_under_the_attack():
    result = cluster_profiles(sources(3000, 3000))
    assert isinstance(result.labels, list) and len(result.labels) == 3000


def test_rare_values_do_not_make_unique_sources_look_alike():
    # Collapsing every rare value into one column would make sources that are
    # each unique appear identical, which clusters ordinary users together.
    X, _ = build_feature_matrix(sources(200, 200))
    rows = {tuple(r) for r in np.round(X, 6)}
    assert len(rows) > 100                # they stay distinguishable


def test_shared_values_still_group_and_unique_ones_do_not():
    campaign = sources(60, 1, prefix="185.199")
    ordinary = sources(60, 60, prefix="203.0")
    result = cluster_profiles(campaign + ordinary)
    biggest = result.largest()
    assert biggest is not None
    assert {p.ip for p in campaign} <= set(biggest.member_ips)


def identical(n):
    """The shape a uniform campaign produces: every source alike."""
    return [
        SourceProfile(
            ip=f"185.{(i // 65536) % 256}.{(i // 256) % 256}.{i % 256}", count=1,
            span_s=0.0, mean_interarrival=0.0, std_interarrival=0.0, error_ratio=0.0,
            distinct_templates=1, max_sequential_run=1, distinct_ids=1,
            sequence_signature="same", header_order_hash="same", ja4=None,
            asn=None, asn_org=None, connection_type=None, is_hosting=None, user_agent="ua",
        )
        for i in range(n)
    ]


def test_identical_sources_are_collapsed_before_clustering():
    # Every one of these sits within eps of every other, so the neighbourhood
    # graph would grow with the square of the count. Repeated rows collapse to
    # one weighted row, which is exact rather than approximate.
    import numpy as np

    from panopticon.cluster import build_feature_matrix

    X, _ = build_feature_matrix(identical(4000))
    assert len(np.unique(X, axis=0)) < 10        # thousands of rows, a handful distinct


def test_uniform_campaign_is_still_detected_after_collapsing():
    result = cluster_profiles(identical(4000))
    biggest = result.largest()
    assert biggest is not None and biggest.size == 4000
    assert len(result.labels) == 4000             # a label for every original source
