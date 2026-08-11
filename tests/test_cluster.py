from panopticon.cluster import cluster_profiles
from panopticon.features import extract_source_profiles
from tests.synth import coordinated, coordinated_with_conn_drift, diverse


def profiles(events):
    return extract_source_profiles(events)


def test_coordinated_group_collapses_to_one_cluster():
    res = cluster_profiles(profiles(coordinated(30)))
    assert len(res.clusters) == 1
    c = res.largest()
    assert c.size == 30
    assert c.shared.get("header_order_hash") == "botfp"
    assert c.shared.get("ja4") == "botja4"
    assert c.hosting_fraction == 1.0


def test_single_signal_drift_still_clusters():
    # connection type varies across members; the rest of the fingerprint holds.
    res = cluster_profiles(profiles(coordinated_with_conn_drift(30)))
    assert len(res.clusters) == 1
    c = res.largest()
    assert c.size == 30
    assert c.shared.get("ja4") == "botja4b"
    assert "connection_type" not in c.shared     # correctly reported as not shared


def test_diverse_users_do_not_form_a_cluster():
    res = cluster_profiles(profiles(diverse(30)))
    assert res.largest() is None                 # all noise, nothing coordinated


def test_campaign_is_isolated_from_the_crowd():
    res = cluster_profiles(profiles(coordinated(30) + diverse(30)))
    assert len(res.clusters) == 1
    c = res.largest()
    assert c.size == 30
    assert set(c.member_ips) == {p.ip for p in profiles(coordinated(30))}


def test_group_below_min_samples_is_not_a_cluster():
    res = cluster_profiles(profiles(coordinated(3)))   # below default min_samples=5
    assert res.largest() is None


def test_empty_input():
    res = cluster_profiles([])
    assert res.clusters == [] and res.labels == []
