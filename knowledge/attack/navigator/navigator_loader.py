"""
GhostRoute — MITRE ATT&CK Navigator Layer Loader
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, Any, Union


class NavigatorLayerLoader:
    """
    Reads and loads MITRE ATT&CK Navigator JSON layers.
    """

    def load_layer(self, source: Union[str, Path, Dict[str, Any]]) -> Dict[str, Any]:
        """
        Parses the JSON payload representing the navigator layer.
        """
        if isinstance(source, dict):
            return source
            
        path = Path(source)
        if not path.exists():
            raise FileNotFoundError(f"Navigator layer file not found: {path}")
            
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
