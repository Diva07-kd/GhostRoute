"""
GhostRoute — ATT&CK Context Enrichment
======================================
Enriches technique identifiers with names and tactics using the central
MITRE ATT&CK STIX catalog.
"""

from __future__ import annotations

from typing import Any

from ghostroute.schema.attack_catalog import get_technique_metadata


def enrich_techniques(technique_ids: list[str]) -> list[dict[str, Any]]:
    """
    Enrich a list of ATT&CK technique IDs with their metadata (name, tactic).

    Parameters
    ----------
    technique_ids: List of technique ID strings (e.g., ["T1047"]).

    Returns
    -------
    List of dictionaries containing technique_id, name, and tactic.
    """
    enriched: list[dict[str, Any]] = []
    seen = set()

    for tid in technique_ids:
        if not tid:
            continue
        # Standardise uppercase
        tid_upper = tid.strip().upper()
        if tid_upper in seen:
            continue
        seen.add(tid_upper)

        meta = get_technique_metadata(tid_upper)
        if meta is not None:
            enriched.append(
                {
                    "technique_id": tid_upper,
                    "name": meta.name,
                    "tactic": meta.tactic,
                }
            )
        else:
            # Fallback for unknown techniques
            enriched.append(
                {
                    "technique_id": tid_upper,
                    "name": "unknown",
                    "tactic": "unknown",
                }
            )

    return enriched
