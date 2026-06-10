"""ThreatLens API entrypoint."""
from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
from slowapi.util import get_remote_address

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
    allow_origins=["http://localhost:5173", "http://localhost:3000", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
def on_startup() -> None:
    Base.metadata.create_all(bind=engine)
    from .seed import ensure_admin
    db = SessionLocal()
    try:
        ensure_admin(db)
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
            "live_feeds_enabled": live_feeds or ["mock-only"]}


for r in (auth.router, iocs.router, search.router, dashboard.router,
          investigations.router, alerts.router, graph.router,
          reports.router, users.router):
    app.include_router(r)
