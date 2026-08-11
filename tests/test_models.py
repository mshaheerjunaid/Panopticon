from panopticon.models import ConnectionEvent, GeoResult, utcnow_iso


def test_geo_result_location_known():
    assert GeoResult().location_known is False
    assert GeoResult(city="Karachi").location_known is True
    assert GeoResult(latitude=24.8, longitude=67.0).location_known is True
    assert GeoResult(latitude=24.8).location_known is False


def test_event_json_round_trip_preserves_nested_geo():
    ev = ConnectionEvent(
        ts=utcnow_iso(),
        request_id="abc",
        ip="203.0.113.9",
        method="GET",
        path="/search",
        status=200,
        user_agent="curl/8.0",
        header_order_hash="deadbeefdeadbeef",
        ja4="t13d1516h2_8daaf6152771_b186095e22b6",
        geo=GeoResult(asn=14061, asn_org="DigitalOcean", city="Frankfurt", confidence="high"),
    )
    back = ConnectionEvent.from_json(ev.to_json())
    assert back == ev
    assert back.geo.asn == 14061
    assert back.geo.city == "Frankfurt"


def test_from_dict_handles_missing_geo():
    ev = ConnectionEvent.from_dict(
        {"ts": "t", "request_id": "r", "ip": None, "method": "GET", "path": "/"}
    )
    assert isinstance(ev.geo, GeoResult)
    assert ev.geo.location_known is False
