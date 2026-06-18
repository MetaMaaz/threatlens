"""ThreatLens API entrypoint."""
from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
from slowapi.util import get_remote_address
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.staticfiles import StaticFiles

from .config import settings
from .database import Base, SessionLocal, engine
from .routers import (
    alerts,
    auth,
    dashboard,
    graph,
    investigations,
    iocs,
    reports,
    search,
    users,
)

limiter = Limiter(key_func=get_remote_address, default_limits=[settings.rate_limit])

app = FastAPI(
    title="ThreatLens API",
    version="1.0.0",
    description="Blue-Team Threat Intelligence Platform — IOC management, enrichment, "
                "scoring, correlation, alerting and investigation.",
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
app.add_middleware(SlowAPIMiddleware)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
def on_startup() -> None:
    Base.metadata.create_all(bind=engine)
    from .models import IOC
    from .seed import ensure_admin, seed_iocs
    db = SessionLocal()
    try:
        ensure_admin(db)
        # Seed the synthetic sample dataset so a fresh deploy shows a populated
        # dashboard immediately. Only runs when the table is empty, so it never
        # clobbers an existing dataset.
        if settings.seed_on_startup and db.query(IOC).count() == 0:
            seed_iocs(db)
    finally:
        db.close()


@app.get("/api/health", tags=["meta"])
def health():
    live_feeds = [name for name, key in {
        "AbuseIPDB": settings.abuseipdb_api_key,
        "VirusTotal": settings.virustotal_api_key,
        "AlienVault OTX": settings.otx_api_key,
    }.items() if key]
    return {"status": "ok", "version": "1.0.0",
            "demo_mode": settings.demo_mode,
            "live_feeds_enabled": live_feeds or ["mock-only"]}


for r in (auth.router, iocs.router, search.router, dashboard.router,
          investigations.router, alerts.router, graph.router,
          reports.router, users.router):
    app.include_router(r)


# ---- Single-origin static serving of the built React app ------------------
def _find_frontend_dist() -> Path | None:
    candidates = []
    if settings.frontend_dist:
        candidates.append(Path(settings.frontend_dist))
    here = Path(__file__).resolve()
    candidates += [
        here.parents[1] / "static",             # backend/static (Docker copy)
        here.parents[2] / "frontend" / "dist",  # repo-root/frontend/dist (local)
        Path("/app/frontend/dist"),
    ]
    for c in candidates:
        if (c / "index.html").is_file():
            return c
    return None


class _SPAStaticFiles(StaticFiles):
    """Serve static assets, falling back to index.html for client-side routes."""

    async def get_response(self, path, scope):
        try:
            return await super().get_response(path, scope)
        except StarletteHTTPException as exc:
            if exc.status_code == 404:
                return await super().get_response("index.html", scope)
            raise


if settings.serve_frontend:
    _dist = _find_frontend_dist()
    if _dist is not None:
        # Mounted last so API routes and /docs take precedence over the SPA.
        app.mount("/", _SPAStaticFiles(directory=str(_dist), html=True), name="spa")
