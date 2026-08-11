"""Population-level detection, which covers the case clustering cannot.

An attacker who varies everything per source is never grouped, so clustering
misses them entirely. Doing that makes the population statistically impossible,
which is what these checks measure.
"""

from panopticon.cluster import cluster_profiles
from panopticon.features import extract_source_profiles
from panopticon.population import MIN_SOURCES, assess, summarize
from tests.synth import coordinated, diverse, source_events


def evasive(n=200):
    """Everything varied per source: fingerprint, headers, route, network."""
    out = []
    for k in range(n):
        out += source_events(f"185.{k // 256}.{k % 256}.9", 1, 0.0, [f"/item/{k}"],
                             f"hdr{k}", f"ja4_{k}", 64500 + k, ua=f"ua{k}", is_hosting=True)
    return out


def profiles(events):
    return extract_source_profiles(events)


def test_evasive_campaign_defeats_clustering_but_not_the_population_check():
    p = profiles(evasive(200))
    assert len(cluster_profiles(p).clusters) == 0        # evasion works against clustering
    finding = assess(p)
    assert finding.score >= 70
    assert any("TLS fingerprint" in r for r in finding.reasons)


def test_ordinary_traffic_is_not_flagged():
    # Real visitors share browser fingerprints, so the ratios stay low.
    finding = assess(profiles(diverse(60)))
    assert finding.score == 0


def test_coordinated_campaign_is_caught_by_clustering_first():
    p = profiles(coordinated(60))
    assert len(cluster_profiles(p).clusters) == 1


def test_small_populations_are_not_judged():
    # A handful of visitors can legitimately be entirely distinct.
    assert assess(profiles(evasive(MIN_SOURCES - 1))).score == 0


def test_snapshot_reports_the_ratios():
    snap = summarize(profiles(evasive(50)))
    assert snap.sources == 50
    assert snap.unique_ja4_ratio == 1.0
    assert snap.unique_header_ratio == 1.0
    assert snap.hosting_fraction == 1.0


def test_empty_population_is_safe():
    assert assess([]).score == 0
    assert summarize([]).sources == 0
