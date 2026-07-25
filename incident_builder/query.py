"""
GhostRoute — Incident Query API
=================================
Exposes query, lookup, and planning APIs for incident cases and assets.
"""

from __future__ import annotations

from typing import Dict, List, Optional
from incident_builder.models import (
    Incident, RootCauseAnalysis, BlastRadius, AffectedAsset,
    EvidenceItem, IncidentTimelineEvent, ContainmentRecommendation
)


class IncidentQueryService:
    """
    Search and search query API layer for incidents and forensic cases.
    """

    def __init__(self, incidents_map: Dict[str, Incident]) -> None:
        self._incidents = incidents_map

    def get_incidents(self) -> List[Incident]:
        """List all active incidents."""
        return list(self._incidents.values())

    def get_incident(self, incident_id: str) -> Optional[Incident]:
        """Find an incident by its STIX-like ID."""
        return self._incidents.get(incident_id)

    def get_root_cause(self, incident_id: str) -> Optional[RootCauseAnalysis]:
        """Lookup RootCauseAnalysis metrics for a target incident."""
        inc = self.get_incident(incident_id)
        return inc.root_cause if inc else None

    def get_blast_radius(self, incident_id: str) -> Optional[BlastRadius]:
        """Get the full blast radius scope of an incident."""
        inc = self.get_incident(incident_id)
        return inc.blast_radius if inc else None

    def get_affected_assets(self, incident_id: str) -> List[AffectedAsset]:
        """Get the list of affected business assets."""
        br = self.get_blast_radius(incident_id)
        return br.affected_assets if br else []

    def get_evidence(self, incident_id: str) -> List[EvidenceItem]:
        """Get all consolidated evidence items for an incident."""
        inc = self.get_incident(incident_id)
        return inc.evidence if inc else []

    def get_timeline(self, incident_id: str) -> List[IncidentTimelineEvent]:
        """Get the chronological timeline of events."""
        inc = self.get_incident(incident_id)
        return inc.timeline if inc else []

    def get_containment_plan(self, incident_id: str) -> List[ContainmentRecommendation]:
        """Get the containment actions plan."""
        inc = self.get_incident(incident_id)
        return inc.containment_recommendations if inc else []
