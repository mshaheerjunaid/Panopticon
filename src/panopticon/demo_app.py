"""A small target app that stands in for a real API, so the simulator and the
detector have realistic routes to work against. Run with:

    uvicorn panopticon.demo_app:app
"""

from __future__ import annotations

from fastapi import FastAPI

from panopticon.config import Settings, get_settings
from panopticon.dashboard import mount_dashboard
from panopticon.geo import GeoProvider, build_geo_provider
from panopticon.middleware import IngestionMiddleware
from panopticon.store import EventStore, build_store


def create_app(
    store: EventStore | None = None,
    geo: GeoProvider | None = None,
    settings: Settings | None = None,
) -> FastAPI:
    settings = settings or get_settings()
    settings.check()
    store = store or build_store(settings)
    geo = geo or build_geo_provider(settings)

    # The generated schema and its explorer name every route, including the
    # dashboard ones, so an unauthenticated scanner would be handed the exact
    # paths and parameters of the privileged surface. Useful while developing,
    # not something to publish, so they are switched off in production.
    published = settings.environment != "production"
    app = FastAPI(
        title="Panopticon demo target",
        docs_url="/docs" if published else None,
        redoc_url="/redoc" if published else None,
        openapi_url="/openapi.json" if published else None,
    )
    app.add_middleware(IngestionMiddleware, store=store, geo=geo, settings=settings)
    app.state.store = store
    app.dependency_overrides[get_settings] = lambda: settings
    mount_dashboard(app, store, settings)

    @app.get("/")
    async def root():
        return {"ok": True}

    @app.get("/search")
    async def search(q: str = ""):
        return {"q": q, "results": []}

    @app.get("/item/{item_id}")
    async def item(item_id: int):
        return {"id": item_id}

    @app.post("/login")
    async def login():
        return {"status": "ok"}

    # A real checkout page answers a GET, and the demo traffic browses to it. With
    # POST only, every fourth request from the campaign came back 405, which is not
    # what a scraper walking a catalogue would see and quietly inflated the error
    # rate the scorer reads.
    @app.get("/checkout")
    async def checkout_page():
        return {"status": "ok"}

    @app.post("/checkout")
    async def checkout():
        return {"status": "ok"}

    return app


app = create_app()
