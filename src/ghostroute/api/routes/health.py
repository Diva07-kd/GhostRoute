"""
GhostRoute API — Health Route
================================
GET /health — liveness check + artifact readiness status.
"""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter

from ghostroute.api.config import get_settings
from ghostroute.api.dependencies import CacheDep, LoaderDep
from ghostroute.api.schemas import ArtifactStatus, HealthResponse

import time

router = APIRouter(tags=["Health"])

_VERSION = "7.0.0"
START_TIME = time.time()


def _artifact_status(path: Path) -> ArtifactStatus:
    if not path.exists():
        return ArtifactStatus(path=str(path), exists=False)
    size = path.stat().st_size
    line_count = None
    if path.suffix in {".jsonl", ".json", ".txt"}:
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                line_count = sum(1 for _ in f)
        except Exception:
            pass
    return ArtifactStatus(path=str(path), exists=True, size_bytes=size, line_count=line_count)


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="API liveness and artifact readiness check",
)
async def health(loader: LoaderDep, cache: CacheDep) -> HealthResponse:
    """Returns the health status of the API and all pipeline artifacts."""
    cfg = get_settings()
    artifacts = {
        "evidence": _artifact_status(cfg.evidence_path),
        "detections": _artifact_status(cfg.detections_path),
        "graph": _artifact_status(cfg.graph_path),
        "attack_paths": _artifact_status(cfg.attack_paths_path),
        "canonical": _artifact_status(cfg.canonical_path),
    }
    all_ready = all(a.exists for a in artifacts.values())
    uptime = time.time() - START_TIME
    return HealthResponse(
        status="healthy" if (loader.is_loaded and all_ready) else "degraded",
        version=_VERSION,
        artifacts=artifacts,
        cache_hit=cache.has("dashboard_stats"),
        uptime_seconds=uptime,
        ready=loader.is_loaded,
    )
