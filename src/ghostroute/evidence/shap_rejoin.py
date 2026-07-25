"""
GhostRoute — SHAP Re-joiner
============================
Handles loading original DetectionResult files and looking up SHAP top features
for individual events, recovering gracefully for missing keys.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any

import structlog

from ghostroute.detection.schema import DetectionResult

if TYPE_CHECKING:
    pass

log = structlog.get_logger(__name__)


def load_detection_results_by_event_id(detections_path: Path) -> dict[str, DetectionResult]:
    """
    Load DetectionResult records from a JSONL file and index them by event_id.

    Parameters
    ----------
    detections_path: Path to the detections JSONL file.

    Returns
    -------
    Dictionary mapping event_id strings to DetectionResult instances.
    """
    log.info("loading_detection_results_for_rejoin", path=str(detections_path))
    indexed_results: dict[str, DetectionResult] = {}

    if not detections_path.exists():
        log.warning("detections_file_not_found", path=str(detections_path))
        return indexed_results

    with open(detections_path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                try:
                    res = DetectionResult.from_jsonl_line(line)
                    indexed_results[res.event_id] = res
                except Exception as exc:
                    log.warning("failed_to_parse_detection_result", line=line, exc=exc)

    log.info("loaded_detections_count", count=len(indexed_results))
    return indexed_results


def lookup_shap_features(
    indexed_results: dict[str, DetectionResult],
    event_id: str,
) -> list[dict[str, Any]] | None:
    """
    Look up the SHAP top features for a given event_id, degrading gracefully
    if the event_id is not present.

    Parameters
    ----------
    indexed_results: Dict mapping event_id to DetectionResult.
    event_id: The event identifier to lookup.

    Returns
    -------
    List of SHAP feature dicts or None if missing or not populated.
    """
    if event_id not in indexed_results:
        log.warning(
            "event_id_missing_from_detections_file_shap_skipped",
            event_id=event_id,
        )
        return None

    det = indexed_results[event_id]
    if not det.campaign_link_prediction:
        return None

    return det.campaign_link_prediction.shap_top_features
