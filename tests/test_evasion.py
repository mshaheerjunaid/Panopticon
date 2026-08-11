"""Evasion by attacking the analysis budget rather than the detector.

Clustering is capped for cost reasons, so how the cap chooses which sources to
keep is a security decision. Choosing badly lets an attacker pad the window until
their real campaign is discarded before it is ever clustered.
"""

from datetime import UTC, datetime, timedelta

from panopticon.engine import analyze
from panopticon.models import ConnectionEvent, GeoResult
from panopticon.store import InMemoryStore

BASE = datetime(2026, 7, 18, 12, tzinfo=UTC)
CAMPAIGN_SIZE = 60


def _add(store, ip, count, header, ja4, paths, asn, hosting):
    for i in range(count):
        store.add(ConnectionEvent(
            ts=(BASE + timedelta(seconds=i * 0.4)).isoformat(), request_id=f"{ip}-{i}",
            ip=ip, method="GET", path=paths[i % len(paths)], status=200, user_agent="x",
            header_order_hash=header, ja4=ja4, geo=GeoResult(asn=asn, is_hosting=hosting),
        ))


def window(noise_sources=0, noise_each=20, group_size=1):
    """A quiet campaign hidden inside louder cover traffic."""
    store = InMemoryStore(capacity=900_000)
    for k in range(CAMPAIGN_SIZE):
        _add(store, f"185.199.{k // 256}.{k % 256}", 6, "botfp", "botja4",
             ["/", "/item/1", "/item/2", "/checkout"], 200000, True)
    for k in range(noise_sources):
        group = k // group_size
        _add(store, f"203.{k // 65536}.{(k // 256) % 256}.{k % 256}", noise_each,
             f"h{group}", f"j{group}", ["/search", "/"], 7000 + group, False)
    return store


def campaign_found(store):
    """Whether a cluster made only of campaign addresses is reported.

    Not whether every member survived the budget. Under a tight budget the
    campaign can be reported with fewer members than it really has, which
    understates its size but still identifies it.
    """
    result = analyze(store, limit=900_000, max_sources=5000)
    return any(
        all(ip.startswith("185.199.") for ip in c.cluster.member_ips)
        for c in result.clusters
    )


def test_campaign_found_in_a_quiet_window():
    assert campaign_found(window())


def test_every_member_is_kept_when_the_budget_allows():
    # The campaign's own cluster, not the largest one. Cover traffic that behaves
    # identically across thousands of sources is itself coordination, so it forms
    # a bigger cluster of its own, which is the correct reading of it.
    result = analyze(window(noise_sources=8000, noise_each=30), limit=900_000, max_sources=5000)
    campaign = next(c.cluster for c in result.clusters
                    if all(ip.startswith("185.199.") for ip in c.cluster.member_ips))
    assert campaign.size == CAMPAIGN_SIZE


def test_louder_cover_traffic_cannot_push_the_campaign_out():
    # Selecting the busiest sources lost the campaign here, because a campaign is
    # deliberately quiet and volume is what the attacker controls.
    assert campaign_found(window(noise_sources=8000, noise_each=30))


def test_one_large_manufactured_group_cannot_take_the_whole_budget():
    # Selecting the largest groups lost the campaign here instead.
    for group_size in (100, 500, 1000, 5000):
        assert campaign_found(window(noise_sources=9000, group_size=group_size)), group_size


def test_something_is_still_reported_when_the_budget_is_exhausted():
    # Filling the budget needs more distinct coordinated groups than it can hold,
    # which is 25,000 addresses and half a million requests. The specific campaign
    # is then unattributed, but the traffic cannot pass as a real audience.
    store = window(noise_sources=25_000, group_size=5)
    result = analyze(store, limit=900_000, max_sources=5000)
    assert result.population.score >= 50
    assert result.clusters
