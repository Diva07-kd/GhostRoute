"""
GhostRoute — Security Session Model
===================================
Defines the Pydantic schema for high-context Security Sessions, aggregating multiple CanonicalEvents.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any
from pydantic import Field, ConfigDict
from ghostroute.schema.canonical_event import CanonicalEvent, EventType


class SecuritySession(CanonicalEvent):
    """
    Correlated Security Session aggregating multiple raw CanonicalEvent records.
    """
    model_config = ConfigDict(
        extra="forbid",
        frozen=False,
    )

    session_id: str = Field(..., description="Unique correlated session identifier")
    start_time: datetime = Field(..., description="Chronological start time of the session")
    end_time: datetime = Field(..., description="Chronological end time of the session")
    user: str | None = Field(default=None, description="Correlated user identity")
    host: str | None = Field(default=None, description="Correlated host identity")
    destination_host: str | None = Field(default=None, description="Destination host involved in session")

    # Partitioned events
    authentication_events: list[CanonicalEvent] = Field(default_factory=list)
    network_events: list[CanonicalEvent] = Field(default_factory=list)
    process_events: list[CanonicalEvent] = Field(default_factory=list)
    firewall_events: list[CanonicalEvent] = Field(default_factory=list)
    dns_events: list[CanonicalEvent] = Field(default_factory=list)
    cloud_events: list[CanonicalEvent] = Field(default_factory=list)

    # Aggregated fields
    event_ids: list[str] = Field(default_factory=list, description="IDs of all member events")
    entities: list[str] = Field(default_factory=list, description="Set of all entities (IPs, users, hosts) involved")
    techniques: list[str] = Field(default_factory=list, description="Associated MITRE ATT&CK techniques")
    confidence: float = Field(default=1.0, ge=0.0, le=1.0, description="Correlation confidence score")
    risk_score: float = Field(default=0.0, ge=0.0, le=1.0, description="Overall session risk/anomaly level")
    timeline: list[dict[str, Any]] = Field(default_factory=list, description="Ordered timeline of event logs")
    supporting_evidence: list[dict[str, Any]] = Field(default_factory=list, description="Associated evidence alerts/metadata")
    explanation: str = Field(default="", description="Human-readable explanation of why events were correlated")

    @classmethod
    def build_from_events(
        cls,
        session_id: str,
        events: list[CanonicalEvent],
        user: str | None = None,
        host: str | None = None,
        destination_host: str | None = None,
        confidence: float = 1.0,
        explanation: str = "",
    ) -> SecuritySession:
        """
        Helper factory to build a SecuritySession from a group of events,
        automatically populating inherited CanonicalEvent attributes.
        """
        if not events:
            raise ValueError("SecuritySession must contain at least one event.")

        # Sort chronologically
        sorted_events = sorted(events, key=lambda e: e.timestamp)
        start_time = sorted_events[0].timestamp
        end_time = sorted_events[-1].timestamp

        # Partition events by type
        auth = []
        net = []
        proc = []
        fw = []
        dns = []
        cloud = []

        for e in sorted_events:
            et = e.event_type
            if et in (EventType.logon, EventType.logon_failed, EventType.kerberos_auth):
                auth.append(e)
            elif et == EventType.network_connection:
                net.append(e)
            elif et == EventType.process_create:
                proc.append(e)
            elif et == EventType.file_access:
                # Classify file access/others accordingly
                fw.append(e)
            else:
                cloud.append(e)

        # Collect metadata
        event_ids = [e.event_id for e in sorted_events]
        entities = []
        for e in sorted_events:
            if e.src_entity not in entities:
                entities.append(e.src_entity)
            if e.dst_entity and e.dst_entity not in entities:
                entities.append(e.dst_entity)

        techniques = list({e.technique_label for e in sorted_events if e.technique_label and e.technique_label != "benign"})

        # Compile timeline
        timeline = []
        for e in sorted_events:
            timeline.append({
                "event_id": e.event_id,
                "timestamp": e.timestamp.isoformat(),
                "event_type": e.event_type.value,
                "src_entity": e.src_entity,
                "dst_entity": e.dst_entity,
                "technique_label": e.technique_label,
            })

        # Calculate max risk / anomaly
        anomaly_scores = [
            e.extra.get("anomaly_score") for e in sorted_events 
            if e.extra.get("anomaly_score") is not None
        ]
        risk_score = max(anomaly_scores) if anomaly_scores else 0.0

        # Build rule matches/evidence
        supporting_evidence = []
        for e in sorted_events:
            rules = e.extra.get("rule_match_ids")
            if rules:
                supporting_evidence.extend(rules)
        supporting_evidence = list(set(supporting_evidence))

        # Infer logon/process names from any event in the session
        process_name = next((e.process_name for e in sorted_events if e.process_name), None)
        parent_process = next((e.parent_process for e in sorted_events if e.parent_process), None)
        command_line = next((e.command_line for e in sorted_events if e.command_line), None)
        logon_id = next((e.logon_id for e in sorted_events if e.logon_id), None)

        # Build inherited CanonicalEvent fields
        source_type = sorted_events[0].source_type
        src_entity = host or user or sorted_events[0].src_entity
        dst_entity = destination_host or sorted_events[0].dst_entity
        primary_event_type = sorted_events[0].event_type

        # Aggregate extra attributes
        extra_attrs = {
            "rule_match_ids": supporting_evidence,
            "anomaly_score": risk_score,
            "is_malicious": any(e.extra.get("is_malicious") for e in sorted_events),
        }

        return cls(
            # Inherited fields
            event_id=session_id,
            timestamp=start_time,
            source_type=source_type,
            src_entity=src_entity,
            dst_entity=dst_entity,
            event_type=primary_event_type,
            logon_id=logon_id,
            process_name=process_name,
            parent_process=parent_process,
            command_line=command_line,
            technique_label=techniques[0] if techniques else None,
            extra=extra_attrs,
            # Session-specific fields
            session_id=session_id,
            start_time=start_time,
            end_time=end_time,
            user=user,
            host=host,
            destination_host=destination_host,
            authentication_events=auth,
            network_events=net,
            process_events=proc,
            firewall_events=fw,
            dns_events=dns,
            cloud_events=cloud,
            event_ids=event_ids,
            entities=entities,
            techniques=techniques,
            confidence=confidence,
            risk_score=risk_score,
            timeline=timeline,
            supporting_evidence=[{"rule_id": r} for r in supporting_evidence],
            explanation=explanation,
        )
