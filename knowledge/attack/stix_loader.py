"""
GhostRoute — MITRE ATT&CK STIX Loader
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, Any, Union
import structlog

log = structlog.get_logger(__name__)


class STIXLoader:
    """
    Loads raw STIX JSON data payloads.
    """

    def load_json(self, source: Union[str, Path, Dict[str, Any]]) -> Dict[str, Any]:
        """
        Parses JSON strings, files, or copies existing dictionaries.
        """
        if isinstance(source, dict):
            return source
            
        source_path = Path(source)
        if not source_path.exists():
            raise FileNotFoundError(f"STIX bundle file not found: {source_path}")
            
        log.info("loading_stix_json_file", file=str(source_path))
        with open(source_path, "r", encoding="utf-8") as f:
            return json.load(f)
