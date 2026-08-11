"""Generate a realistic mixed workload so the whole pipeline can be seen end to
end, and a naive per-IP rate limiter to show what Panopticon catches that per-IP
limiting cannot. Run a demonstration with:

    python -m panopticon.simulator
"""

from __future__ import annotations

import random
from collections import defaultdict
from datetime import UTC, datetime, timedelta

from panopticon.models import ConnectionEvent, GeoResult
from panopticon.store import EventStore, InMemoryStore

_BASE = datetime(2026, 7, 18, 12, 0, 0, tzinfo=UTC)
_BOT_UAS = ["python-requests/2.32", "Go-http-client/2.0", "curl/8.7"]
_HUMAN_UAS = [
    "Mozilla/5.0 (Windows NT 10.0) Chrome/126 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5) Safari/605.1",
    "Mozilla/5.0 (X11; Linux x86_64) Firefox/127.0",
]
# A real audience shares browser fingerprints between its members, because there
# are only so many builds in circulation. Modelling that faithfully is what makes
# a campaign randomising per source visible at the population level.
_HUMAN_FINGERPRINTS = [
    ("chrome126win", "t13d1516h2_8daaf6152771_e5627efa2ab1"),
    ("safari17ios", "t13d1715h2_5b57614c22b0_3d5424432f57"),
    ("firefox127lin", "t13d1714h2_5b57614c22b0_93c746dc12af"),
]


def build_workload(bots: int = 200, users: int = 50, seed: int = 1) -> list[ConnectionEvent]:
    rng = random.Random(seed)
    events: list[ConnectionEvent] = []

    # One campaign: many addresses, one shared fingerprint and ASN, a fast catalog
    # walk toward checkout. The user agent rotates to prove it is not the anchor.
    walk = ["/", "/item/{}", "/item/{}", "/checkout"]
    for k in range(bots):
        ip = f"185.199.{k // 256}.{k % 256}"
        start = _BASE + timedelta(seconds=rng.uniform(0, 30))
        for i in range(12):
            path = walk[i % len(walk)]
            path = path.format(1000 + i) if "{}" in path else path
            events.append(ConnectionEvent(
                ts=(start + timedelta(seconds=i * 0.4)).isoformat(),
                request_id=f"bot-{k}-{i}", ip=ip, method="GET", path=path, status=200,
                user_agent=rng.choice(_BOT_UAS), header_order_hash="botswarm",
                ja4="t13d1516h2_botlib00_0abcd",
                geo=GeoResult(asn=200000, asn_org="CheapCloud LLC", is_hosting=True),
            ))

    # Ordinary users: each its own fingerprint, ASN, routes and human pace.
    for k in range(users):
        ip = f"203.0.{k // 256}.{k % 256}"
        start = _BASE + timedelta(seconds=rng.uniform(0, 300))
        for i in range(rng.randint(1, 5)):
            path = rng.choice(["/", "/search", f"/item/{rng.randint(1, 9999)}"])
            events.append(ConnectionEvent(
                ts=(start + timedelta(seconds=i * rng.uniform(3, 15))).isoformat(),
                request_id=f"user-{k}-{i}", ip=ip, method="GET", path=path, status=200,
                user_agent=rng.choice(_HUMAN_UAS),
                header_order_hash=_HUMAN_FINGERPRINTS[k % 3][0],
                ja4=_HUMAN_FINGERPRINTS[k % 3][1],
                geo=GeoResult(asn=7000 + k, asn_org=f"Residential ISP {k}",
                              connection_type="cable/DSL", is_hosting=False),
            ))
    return events


def load_into_store(store: EventStore, events: list[ConnectionEvent]) -> None:
    for e in events:
        store.add(e)


def naive_block_count(events: list[ConnectionEvent], limit: int = 100) -> int:
    """A per-IP request cap, the naive defence. Returns how many requests it would
    block. A rotating campaign sends few requests per address, so this sees almost
    nothing."""
    per_ip: dict[str, int] = defaultdict(int)
    for e in events:
        if e.ip:
            per_ip[e.ip] += 1
    return sum(c - limit for c in per_ip.values() if c > limit)


def _demo() -> None:
    from panopticon.engine import analyze

    events = build_workload()
    store = InMemoryStore(capacity=100000)
    load_into_store(store, events)
    result = analyze(store, limit=100000)

    print(f"events: {len(events)}  sources: {len(result.sources)}")
    print(f"naive per-IP cap blocks: {naive_block_count(events)} requests")
    print(f"clusters found: {len(result.clusters)}")
    for ac in result.clusters:
        c = ac.cluster
        print(f"  cluster {c.cluster_id}: {c.size} sources, risk {ac.score.score}, "
              f"hosting {c.hosting_fraction:.0%}, shared {c.shared}")
    print(f"flagged sources: {len(result.flagged)} (top reason: "
          f"{result.flagged[0].score.reasons if result.flagged else 'none'})")


if __name__ == "__main__":
    _demo()
