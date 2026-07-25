"""
GhostRoute — Metadata Normalizer
"""

from __future__ import annotations

from typing import Dict, Any, List, Optional


class MetadataNormalizer:
    """
    Standardizes authors, references, descriptions, and rule versions.
    """

    def normalize(self, parsed: Dict[str, Any]) -> Dict[str, Any]:
        author = parsed.get("author") or "Unknown Author"
        if isinstance(author, list):
            author = ", ".join(author)
        
        refs = parsed.get("references") or []
        if isinstance(refs, str):
            refs = [refs]

        return {
            "title": str(parsed.get("title", "")).strip(),
            "description": str(parsed.get("description", "")).strip(),
            "author": author.strip(),
            "references": [str(r).strip() for r in refs if r],
            "version": str(parsed.get("version", "1.0.0")).strip(),
            "status": str(parsed.get("status", "stable")).lower().strip()
        }
