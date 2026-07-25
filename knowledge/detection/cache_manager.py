"""
GhostRoute — Detection Bundle Cache Manager
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, Any, Optional
import structlog
from .models import DetectionBundle

log = structlog.get_logger(__name__)


class DetectionCacheManager:
    """
    Serializes and loads parsed DetectionBundle structures from JSON cache files.
    """

    def __init__(self, cache_dir: Path):
        self.cache_dir = cache_dir
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.cache_file = self.cache_dir / "detection_parsed_cache.json"

    def save_parsed_bundle(self, bundle: DetectionBundle):
        try:
            log.info("saving_parsed_bundle_to_cache_file", path=str(self.cache_file))
            with open(self.cache_file, "w", encoding="utf-8") as f:
                f.write(bundle.model_dump_json(indent=2))
        except Exception as e:
            log.error("failed_saving_bundle_cache", error=str(e))

    def load_parsed_bundle(self) -> Optional[DetectionBundle]:
        if not self.cache_file.exists():
            return None
        try:
            log.info("loading_parsed_bundle_from_cache_file", path=str(self.cache_file))
            with open(self.cache_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            return DetectionBundle.model_validate(data)
        except Exception as e:
            log.warn("failed_loading_deserialized_bundle_cache", error=str(e))
            return None
