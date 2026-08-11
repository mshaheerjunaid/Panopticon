from panopticon.cluster import cluster_profiles
from panopticon.features import extract_source_profiles
from panopticon.scoring import score_cluster, score_source
from tests.synth import coordinated, source_events


def prof(events, ip):
    return {p.ip: p for p in extract_source_profiles(events)}[ip]


def test_benign_single_request_is_zero_risk():
    evs = source_events("203.0.113.9", 1, 0.0, ["/"], "h", "j", 20001,
                        conn="cable/dsl", is_hosting=False)
    s = score_source(prof(evs, "203.0.113.9"))
    assert s.score == 0 and s.reasons == []


def test_enumeration_is_flagged():
    paths = [f"/item/{i}" for i in range(1, 11)]
    evs = source_events("203.0.113.9", 10, 5.0, paths, "h", "j", 20001, is_hosting=False)
    s = score_source(prof(evs, "203.0.113.9"))
    assert s.score >= 15
    assert any("sequential ids" in r for r in s.reasons)


def test_hosting_plus_cadence_plus_hammering_add_up():
    evs = source_events("45.66.0.1", 20, 0.2, ["/"], "h", "j", 64500, is_hosting=True)
    s = score_source(prof(evs, "45.66.0.1"))
    assert s.score == 35                      # 15 hosting + 15 cadence + 5 single endpoint
    assert any("hosting" in r for r in s.reasons)
    assert any("cadence" in r for r in s.reasons)


def test_cluster_membership_dominates():
    profs = extract_source_profiles(coordinated(30))
    c = cluster_profiles(profs).largest()
    members = [p for p in profs if p.ip in set(c.member_ips)]
    cs = score_cluster(c, members)
    assert cs.score >= 55                     # 40 coordination + 15 hosting
    assert any("coordinated cluster" in r for r in cs.reasons)


def test_score_is_capped_at_100():
    paths = [f"/item/{i}" for i in range(1, 41)]
    evs = source_events("45.66.0.9", 40, 0.1, paths, "h", "j", 64500,
                        is_hosting=True, status=500)
    s = score_source(prof(evs, "45.66.0.9"), in_cluster=True, cluster_size=100)
    assert s.score == 100


def test_score_cluster_does_not_crash_on_empty_members():
    # Unreachable in normal flow, but the empty case must not raise, since the
    # engine's .get(cid, []) can in principle hand it an empty list.
    from panopticon.cluster import Cluster

    empty = Cluster(cluster_id=0, member_ips=[], size=0, shared={},
                    hosting_fraction=0.0, asn_breakdown={}, sample_sequence="x")
    assert score_cluster(empty, []).score == 0
