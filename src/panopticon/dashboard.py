"""The dashboard: a read-only console showing what the engine currently sees.

Closed unless a token is configured, since it exposes network telemetry about
identifiable people. Values reach the page as text nodes rather than markup, so
hostile telemetry cannot execute in an operator's browser.
"""

from __future__ import annotations

import threading
import time
from collections import defaultdict

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse
from starlette.concurrency import run_in_threadpool

from panopticon.config import Settings, get_settings
from panopticon.engine import AnalysisResult, analyze
from panopticon.features import normalize_path
from panopticon.security import MAX_PATH, clean_text, token_matches
from panopticon.simulator import naive_block_count
from panopticon.store import EventStore
from panopticon.ui import PAGE, SCRIPT_HASHES, STYLE_HASHES

NAIVE_LIMIT = 100

# The policy names the exact script and style blocks by hash, so inline content
# in general stays forbidden. Anything injected into the page cannot execute.
_SECURITY_HEADERS = {
    "Content-Security-Policy": (
        f"default-src 'none'; script-src {SCRIPT_HASHES}; style-src {STYLE_HASHES}; "
        "connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def _bearer(request: Request) -> str | None:
    auth = request.headers.get("authorization", "")
    return auth[7:].strip() if auth.lower().startswith("bearer ") else None


def check_token(request: Request, settings: Settings) -> None:
    expected = settings.dashboard_token
    if not expected:
        raise HTTPException(503, "dashboard is closed, no token configured")
    if not token_matches(_bearer(request), expected):
        raise HTTPException(401, "invalid token")


class _Cached:
    """One analysis at a time, and reuse a fresh result rather than repeating it.

    Analysis is the most expensive thing this service does. Several open consoles
    polling together would otherwise each start their own pass, multiplying both
    the memory and the CPU for no extra information.
    """

    def __init__(self, ttl: float = 3.0):
        self._lock = threading.Lock()
        self._ttl = ttl
        self._at = 0.0
        self._value: tuple[list, AnalysisResult] | None = None

    def get(self, store: EventStore, settings: Settings):
        with self._lock:
            now = time.monotonic()
            if self._value is None or now - self._at > self._ttl:
                events = store.recent(settings.max_sources_per_analysis * 4)
                result = analyze(store, max_sources=settings.max_sources_per_analysis)
                self._value = (events, result)
                self._at = now
            return self._value


def _representative(sources, limit: int):
    """Trim the source list without dropping whole entities.

    Taking the highest scoring sources looks reasonable and is wrong: one large
    cluster can fill the entire allowance, so smaller entities vanish from the
    payload even though the response still reports them. The console then draws a
    circle for an entity it has no members for.

    Each entity contributes in turn, highest scoring first, so every entity the
    response mentions is present in it.
    """
    if len(sources) <= limit:
        return sorted(sources, key=lambda s: s.score.score, reverse=True)

    groups: dict[int, list] = defaultdict(list)
    for s in sources:
        groups[s.cluster_id].append(s)
    for members in groups.values():
        members.sort(key=lambda s: s.score.score, reverse=True)

    order = sorted(groups.values(), key=len, reverse=True)
    chosen: list = []
    depth = 0
    while len(chosen) < limit and any(len(g) > depth for g in order):
        for members in order:
            if len(chosen) >= limit:
                break
            if len(members) > depth:
                chosen.append(members[depth])
        depth += 1
    return sorted(chosen, key=lambda s: s.score.score, reverse=True)


def _events_for(store: EventStore, settings: Settings, ip: str):
    found = [e for e in store.recent(settings.max_sources_per_analysis * 4) if e.ip == ip]
    found.reverse()
    return found


def build_router(store: EventStore, settings: Settings) -> APIRouter:
    cache = _Cached()

    # The guard closes over the same settings the routes use, so authentication
    # can never be checked against a different configuration than it serves.
    def require_token(request: Request) -> None:
        check_token(request, settings)

    # The token guards the data, not the page. A browser cannot send an
    # Authorization header when you type a URL into it, so gating the HTML shell
    # made the console unreachable by normal browsing. The shell carries no
    # telemetry: it is an empty page that asks for a token and then fetches with
    # it. Every endpoint that returns actual data still requires the token.
    router = APIRouter(prefix="/panopticon")
    gated = [Depends(require_token)]

    @router.get("/api/state", dependencies=gated)
    async def state():
        # Clustering is CPU bound and measured at hundreds of milliseconds on a
        # wide window. Running it on the event loop stalls every other request,
        # including ingestion, so the tool would go blind under the load it is
        # meant to watch. It runs in a worker thread instead.
        events, result = await run_in_threadpool(cache.get, store, settings)
        clustered = [s for s in result.sources if s.cluster_id != -1]

        return JSONResponse(
            {
                # The comparison the project exists to make, on identical traffic.
                "defence": {
                    "requests_total": len(events),
                    # The store keeps a rolling window, so requests_total stops
                    # rising once it is full. The console needs the capacity to
                    # say that, rather than showing a counter that looks stuck.
                    "window_capacity": getattr(settings, "event_capacity", 10000),
                    "sources_total": len(result.sources),
                    "naive_limit": NAIVE_LIMIT,
                    "naive_blocked_requests": naive_block_count(events, NAIVE_LIMIT),
                    "naive_blocked_sources": sum(
                        1 for s in result.sources if s.profile.count > NAIVE_LIMIT
                    ),
                    "clusters_found": len(result.clusters),
                    "sources_clustered": len(clustered),
                    "sources_flagged": len(result.flagged),
                },
                # Reported separately from clustering, because it is what
                # catches a campaign that made every source look different.
                "population": {
                    "score": result.population.score,
                    "reasons": result.population.reasons,
                    "unique_ja4_ratio": (result.population.snapshot.unique_ja4_ratio
                                         if result.population.snapshot else None),
                    "unique_header_ratio": (result.population.snapshot.unique_header_ratio
                                            if result.population.snapshot else None),
                },
                "synthetic_geo": any(s.profile.synthetic_geo for s in result.sources),
                "clusters": [
                    {
                        "id": a.cluster.cluster_id,
                        "size": a.cluster.size,
                        "risk": a.score.score,
                        "hosting_fraction": round(a.cluster.hosting_fraction, 3),
                        "shared": {k: str(v) for k, v in a.cluster.shared.items()},
                        "asn_breakdown": a.cluster.asn_breakdown,
                        "reasons": a.score.reasons,
                    }
                    for a in sorted(result.clusters, key=lambda a: a.score.score, reverse=True)
                ],
                "sources": [
                    {
                        "ip": s.profile.ip,
                        "risk": s.score.score,
                        "cluster_id": s.cluster_id,
                        "requests": s.profile.count,
                        "asn": s.profile.asn,
                        "asn_org": s.profile.asn_org,
                        "connection_type": s.profile.connection_type,
                        "hosting": s.profile.is_hosting,
                        "ja4": s.profile.ja4,
                        "user_agent": s.profile.user_agent,
                        "city": s.profile.city,
                        "country": s.profile.country,
                        "lat": s.profile.latitude,
                        "lon": s.profile.longitude,
                        "confidence": s.profile.confidence,
                        # Reported separately from clustering, because it is what
                # catches a campaign that made every source look different.
                "population": {
                    "score": result.population.score,
                    "reasons": result.population.reasons,
                    "unique_ja4_ratio": (result.population.snapshot.unique_ja4_ratio
                                         if result.population.snapshot else None),
                    "unique_header_ratio": (result.population.snapshot.unique_header_ratio
                                            if result.population.snapshot else None),
                },
                "synthetic_geo": s.profile.synthetic_geo,
                        "reasons": s.score.reasons,
                    }
                    for s in _representative(result.sources, 400)
                ],
            },
            headers=_SECURITY_HEADERS,
        )

    @router.get("/api/source", dependencies=gated)
    async def source(ip: str = Query(min_length=1, max_length=128)):
        """The request sequence for one source, so an operator can watch what it did."""
        wanted = clean_text(ip, 128)
        events = await run_in_threadpool(_events_for, store, settings, wanted)
        if not events:
            raise HTTPException(404, "no records for that source")
        first = events[0].ts
        return JSONResponse(
            {
                "ip": wanted,
                "requests": len(events),
                "timeline": [
                    {
                        "ts": e.ts,
                        "offset": _seconds_between(first, e.ts),
                        "method": e.method,
                        "path": clean_text(e.path or "", MAX_PATH),
                        "route": normalize_path(e.path or ""),
                        "status": e.status,
                    }
                    for e in events[:300]
                ],
            },
            headers=_SECURITY_HEADERS,
        )

    @router.get("", response_class=HTMLResponse)
    async def ui():
        return HTMLResponse(PAGE, headers=_SECURITY_HEADERS)

    return router


def _seconds_between(start: str, ts: str) -> float:
    from datetime import datetime

    return round((datetime.fromisoformat(ts) - datetime.fromisoformat(start)).total_seconds(), 2)


def mount_dashboard(app: FastAPI, store: EventStore, settings: Settings | None = None) -> None:
    app.include_router(build_router(store, settings or get_settings()))
