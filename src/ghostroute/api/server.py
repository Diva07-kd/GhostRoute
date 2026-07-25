"""
GhostRoute API — Server (App Factory)
========================================
Creates the FastAPI application, mounts static files, registers all routers,
and warms up the data cache on startup.
"""

from __future__ import annotations

import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from ghostroute.api.config import get_settings
from ghostroute.api.routes import dashboard, health, metrics
from ghostroute.api.services.cache import DataCache
from ghostroute.api.services.loader import DataLoader

START_TIME = time.time()


@asynccontextmanager
async def lifespan(app: FastAPI):  # type: ignore[type-arg]
    """Load all artifacts and warm up the cache on startup."""
    cfg = get_settings()
    loader = DataLoader()
    loader.load(
        evidence_path=cfg.evidence_path,
        detections_path=cfg.detections_path,
        graph_path=cfg.graph_path,
        attack_paths_path=cfg.attack_paths_path,
        canonical_path=cfg.canonical_path,
    )
    cache = DataCache(ttl_seconds=cfg.cache_ttl_seconds)

    app.state.loader = loader
    app.state.cache = cache

    print(
        f"[GhostRoute] Loaded {loader.total_evidence:,} evidence packets, "
        f"{loader.total_events:,} events, {loader.total_entities} entities."
    )

    yield

    # Cleanup on shutdown
    cache.clear()


def create_app() -> FastAPI:
    cfg = get_settings()

    app = FastAPI(
        title=cfg.api_title,
        version=cfg.api_version,
        description=cfg.api_description,
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
    )

    # CORS — allow all for local SOC analyst usage
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # API routes
    app.include_router(health.router)
    app.include_router(dashboard.router)
    app.include_router(metrics.router)

    # Static frontend — served at /
    static_dir = Path(__file__).parent.parent / "dashboard" / "static"
    if static_dir.exists():
        app.mount("/", StaticFiles(directory=str(static_dir), html=True), name="static")

    return app


# Module-level app instance (for uvicorn)
app = create_app()
