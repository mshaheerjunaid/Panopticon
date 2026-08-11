from panopticon.features import (
    _sequence_signature,
    extract_source_profiles,
    normalize_path,
)
from panopticon.models import ConnectionEvent, GeoResult
from tests.synth import source_events


def test_normalize_path_templates_ids():
    assert normalize_path("/item/12345") == "/item/{id}"
    assert normalize_path("/user/deadbeef1234/posts") == "/user/{id}/posts"
    assert normalize_path("/search") == "/search"


def test_sequence_signature_ignores_ids_keeps_route():
    sig1 = _sequence_signature([normalize_path(p) for p in ["/", "/item/1", "/item/2"]])
    sig2 = _sequence_signature([normalize_path(p) for p in ["/", "/item/77", "/item/88"]])
    assert sig1 == sig2


def test_profiles_group_by_ip_and_skip_missing_ip():
    evs = source_events("1.1.1.1", 4, 1.0, ["/", "/item/1"], "h", "j", 100)
    evs += source_events("2.2.2.2", 2, 2.0, ["/search"], "h2", "j2", 200)
    evs.append(ConnectionEvent(ts="2026-07-18T12:00:00+00:00", request_id="x",
                               ip=None, method="GET", path="/", geo=GeoResult()))
    profs = {p.ip: p for p in extract_source_profiles(evs)}
    assert set(profs) == {"1.1.1.1", "2.2.2.2"}
    assert profs["1.1.1.1"].count == 4
    assert profs["1.1.1.1"].distinct_templates == 2      # "/" and "/item/{id}"
    assert profs["2.2.2.2"].mean_interarrival == 2.0


def test_error_ratio():
    evs = source_events("1.1.1.1", 4, 1.0, ["/"], "h", "j", 100, status=500)
    assert extract_source_profiles(evs)[0].error_ratio == 1.0
