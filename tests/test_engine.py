from panopticon.engine import analyze
from panopticon.simulator import build_workload, load_into_store, naive_block_count
from panopticon.store import InMemoryStore


def loaded_store(bots, users, seed=7):
    store = InMemoryStore(capacity=100000)
    load_into_store(store, build_workload(bots=bots, users=users, seed=seed))
    return store


def test_analyze_flags_the_campaign_not_the_users():
    result = analyze(loaded_store(100, 40), limit=100000)
    assert len(result.clusters) == 1
    ac = result.clusters[0]
    assert ac.cluster.size == 100
    assert ac.score.score >= 55

    clustered = [s for s in result.sources if s.cluster_id != -1]
    noise = [s for s in result.sources if s.cluster_id == -1]
    assert len(clustered) == 100
    assert max((s.score.score for s in noise), default=0) < ac.score.score


def test_naive_per_ip_limiter_waves_the_swarm_through():
    events = build_workload(bots=100, users=40, seed=7)
    # each bot address sends only 12 requests, so a per-IP cap of 100 blocks nothing
    assert naive_block_count(events, limit=100) == 0

    result = analyze(loaded_store(100, 40), limit=100000)
    assert result.clusters[0].cluster.size == 100      # Panopticon still catches all of it


def test_flagged_are_all_from_the_cluster():
    result = analyze(loaded_store(80, 50), limit=100000)
    flagged_ips = {s.profile.ip for s in result.flagged}
    cluster_ips = {ip for s in result.sources if s.cluster_id != -1 for ip in [s.profile.ip]}
    assert flagged_ips == cluster_ips
