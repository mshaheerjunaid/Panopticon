"""Ingestion middleware. Resolves the true client IP, captures the signals the
detector needs (header order, TLS fingerprint from the edge, user agent), and
records an enriched event after the response is produced.
"""

from __future__ import annotations

import hashlib
import logging
import uuid

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request

from panopticon.config import Settings, get_settings
from panopticon.geo import GeoProvider, NullGeoProvider
from panopticon.models import ConnectionEvent, GeoResult, utcnow_iso
from panopticon.net import resolve_client_ip
from panopticon.security import (
    MAX_PATH,
    MAX_UA,
    accept_ja4,
    clean,
    clean_text,
    pseudonymize_ip,
)
from panopticon.store import EventStore

# Set by the edge (Caddy) over the trusted internal hop. Absent in single-node builds.
JA4_HEADER = "x-panopticon-ja4"

log = logging.getLogger("panopticon.ingest")


def peer_looks_rewritten(peer: str | None, xff: str | None) -> bool:
    """A proxy appends the client's address to the chain, it does not put its own
    address there. So finding the socket peer inside the chain means something
    upstream replaced it, usually an ASGI server with proxy headers enabled. That
    silently breaks the trust boundary, so it is worth saying out loud."""
    if not peer or not xff:
        return False
    return peer.strip() in {h.strip() for h in xff.split(",")}


def header_order_hash(names) -> str:
    joined = ",".join(n.lower() for n in names)
    return hashlib.sha256(joined.encode()).hexdigest()[:16]


class IngestionMiddleware(BaseHTTPMiddleware):
    def __init__(
        self,
        app,
        store: EventStore,
        geo: GeoProvider | None = None,
        settings: Settings | None = None,
    ):
        super().__init__(app)
        self._store = store
        self._geo = geo or NullGeoProvider()
        self._settings = settings or get_settings()
        self._warned = False

    async def dispatch(self, request: Request, call_next):
        peer = request.client.host if request.client else None
        xff = request.headers.get("x-forwarded-for")
        ip = resolve_client_ip(peer, xff, self._settings.trusted_networks)
        if not self._warned and peer_looks_rewritten(peer, xff):
            self._warned = True
            log.warning(
                "socket peer %s also appears in X-Forwarded-For, so the server layer "
                "is probably rewriting it. Run with proxy headers disabled, see "
                "panopticon.serve, or the forwarded address and TLS fingerprint "
                "cannot be trusted.", peer,
            )
        order_hash = header_order_hash(request.headers.keys())
        # Only believe the edge fingerprint if a trusted proxy handed it over.
        # A client can set this header too, and a forged per-request value would
        # defeat clustering outright.
        ja4 = accept_ja4(
            request.headers.get(JA4_HEADER), peer, self._settings.trusted_networks
        )
        ua = clean(request.headers.get("user-agent"), MAX_UA)
        req_id = uuid.uuid4().hex

        response = await call_next(request)

        # Local enrichment is in-process and fast, so recording inline adds no
        # meaningful latency. With a network geo provider this moves off-path.
        geo = self._geo.lookup(ip) if ip else GeoResult()
        if ip and self._settings.pseudonymize_ips:
            ip = pseudonymize_ip(ip, self._settings.pseudonym_salt)

        self._store.add(
            ConnectionEvent(
                ts=utcnow_iso(),
                request_id=req_id,
                ip=ip,
                method=request.method,
                path=clean_text(request.url.path, MAX_PATH),
                status=response.status_code,
                user_agent=ua,
                header_order_hash=order_hash,
                ja4=ja4,
                geo=geo,
            )
        )
        return response
