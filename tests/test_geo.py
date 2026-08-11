import pytest

from panopticon.geo import (
    MaxMindGeoProvider,
    NullGeoProvider,
    build_geo_provider,
    derive_confidence,
)


class FakeReader:
    def __init__(self, record):
        self._record = record

    def get(self, ip):
        return self._record


class BrokenReader:
    def get(self, ip):
        raise RuntimeError("db corrupt")


@pytest.mark.parametrize(
    "conn,radius,expected",
    [
        ("cellular", None, "low"),
        ("cable/DSL", None, "high"),   # case-insensitive
        ("corporate", None, "medium"),
        (None, 10, "high"),
        (None, 50, "medium"),
        (None, 500, "low"),
        (None, None, None),
    ],
)
def test_derive_confidence(conn, radius, expected):
    assert derive_confidence(conn, radius) == expected


def test_maxmind_maps_asn_and_city():
    asn = FakeReader({"autonomous_system_number": 14061, "autonomous_system_organization": "DigitalOcean"})
    city = FakeReader(
        {
            "country": {"names": {"en": "Germany"}},
            "city": {"names": {"en": "Frankfurt"}},
            "location": {"latitude": 50.11, "longitude": 8.68, "accuracy_radius": 20},
        }
    )
    g = MaxMindGeoProvider(city=city, asn=asn).lookup("1.1.1.1")
    assert (g.asn, g.asn_org) == (14061, "DigitalOcean")
    assert (g.country, g.city) == ("Germany", "Frankfurt")
    assert (g.latitude, g.longitude, g.accuracy_radius_km) == (50.11, 8.68, 20)
    assert g.confidence == "high"          # derived from the 20km radius


def test_maxmind_maps_anonymity_flags():
    anon = FakeReader({"is_hosting_provider": True, "is_anonymous_vpn": True})
    g = MaxMindGeoProvider(anonymous=anon).lookup("1.1.1.1")
    assert g.is_hosting is True and g.is_vpn is True
    assert g.is_proxy is False and g.is_tor is False


def test_lookup_never_raises_on_broken_reader():
    g = MaxMindGeoProvider(asn=BrokenReader()).lookup("1.1.1.1")
    assert g.asn is None                   # failure degrades to empty, no exception


def test_missing_records_leave_fields_blank():
    g = MaxMindGeoProvider(city=FakeReader(None), asn=FakeReader(None)).lookup("1.1.1.1")
    assert g.location_known is False and g.asn is None


def test_null_provider_is_empty():
    assert NullGeoProvider().lookup("1.1.1.1").location_known is False


def test_factory_returns_null_when_no_paths():
    class S:
        geo_paths = {"city": "", "asn": ""}

    assert isinstance(build_geo_provider(S()), NullGeoProvider)
