"""Synthetic traffic for tests. Not collected by pytest (no test_ prefix)."""

from datetime import UTC, datetime, timedelta

from panopticon.models import ConnectionEvent, GeoResult

BASE = datetime(2026, 7, 18, 12, 0, 0, tzinfo=UTC)


def source_events(
    ip, n, gap, paths, header_hash, ja4, asn,
    *, ua="ua", conn=None, is_hosting=None, status=200,
):
    out = []
    for i in range(n):
        ts = BASE + timedelta(seconds=i * gap)
        out.append(
            ConnectionEvent(
                ts=ts.isoformat(), request_id=f"{ip}-{i}", ip=ip,
                method="GET", path=paths[i % len(paths)], status=status,
                user_agent=ua, header_order_hash=header_hash, ja4=ja4,
                geo=GeoResult(asn=asn, connection_type=conn, is_hosting=is_hosting),
            )
        )
    return out


def coordinated(count=30):
    """A campaign: many IPs, one shared fingerprint, ASN, sequence and cadence,
    with a rotating user agent to prove UA is not what holds the cluster."""
    seq = ["/", "/item/1", "/item/2", "/item/3"]
    out = []
    for k in range(count):
        ip = f"45.66.{k // 256}.{k % 256}"
        out += source_events(ip, 8, 0.5, seq, "botfp", "botja4", 64500,
                             ua=f"ua{k}", conn=None, is_hosting=True)
    return out


def coordinated_with_conn_drift(count=30):
    """Same campaign, but connection type varies across members. One signal drifts
    while the rest hold, so it must still cluster."""
    seq = ["/", "/item/1", "/item/2", "/item/3"]
    conns = ["cable/dsl", "cellular", None]
    out = []
    for k in range(count):
        ip = f"91.92.{k // 256}.{k % 256}"
        out += source_events(ip, 8, 0.5, seq, "botfp2", "botja4b", 64500,
                             ua=f"z{k}", conn=conns[k % 3], is_hosting=True)
    return out


# Real visitors do not each have their own fingerprint. There are only so many
# browser builds, so a crowd shares a small pool between them. Modelling this
# correctly matters: it is what makes a campaign that randomises per source stand
# out at the population level.
BROWSER_FINGERPRINTS = [
    ("chrome126win", "t13d1516h2_8daaf6152771_e5627efa2ab1"),
    ("safari17ios", "t13d1715h2_5b57614c22b0_3d5424432f57"),
    ("firefox127lin", "t13d1714h2_5b57614c22b0_93c746dc12af"),
    ("chrome125mac", "t13d1516h2_8daaf6152771_02713d6af862"),
]


def diverse(count=30):
    """Ordinary users: their own ASN, routes and human cadence, but sharing
    browser fingerprints the way a real audience does."""
    routes = [["/"], ["/search"], ["/item/9"], ["/", "/search"], ["/checkout"]]
    out = []
    for k in range(count):
        ip = f"203.0.{k}.{(k * 7) % 256}"
        hdr, ja4 = BROWSER_FINGERPRINTS[k % len(BROWSER_FINGERPRINTS)]
        out += source_events(ip, 2 + k % 3, 4.0 + k % 5, routes[k % len(routes)],
                             hdr, ja4, 20000 + k, ua=f"real{k}",
                             conn="cable/dsl", is_hosting=False)
    return out
