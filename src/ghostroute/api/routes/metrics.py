"""
GhostRoute API — Metrics Route
================================
GET /metrics — time-series detection bins, anomaly score histogram,
               rule frequency breakdown, technique heatmap.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter

from ghostroute.api.dependencies import CacheDep, LoaderDep
from ghostroute.api.schemas import MetricsResponse
from ghostroute.api.services.statistics import compute_metrics

router = APIRouter(tags=["Metrics"])


@router.get(
    "/metrics",
    response_model=MetricsResponse,
    summary="Detection metrics — histograms, timelines, heatmaps",
)
async def get_metrics(loader: LoaderDep, cache: CacheDep) -> Any:
    """
    Returns:
    - Anomaly score distribution histogram (IF scores)
    - Risk score distribution histogram
    - Top Sigma rule match counts
    - Hourly detection timeline (flagged vs total)
    - Entity × technique heatmap
    """
    cached = cache.get("metrics")
    if cached is not None:
        return cached
    result = compute_metrics(loader)
    cache.set("metrics", result)
    return result
