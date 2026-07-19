"""
GhostRoute — Canonical Event Schema
====================================
This is THE contract between the Adapter Layer and every downstream phase.

Design principle: "The Adapter Layer is the only layer that knows where the
data came from." Once a raw log record is converted to a CanonicalEvent,
all downstream code (feature engineering, detection, graph, reconstruction)
operates purely on CanonicalEvent objects. This means:

  - Detection rules never inspect source-specific field names.
  - The graph engine never branch-cases on EVTX vs LANL vs Mordor.
  - Adding a new log source = one new adapter, zero downstream changes.

WHY strict validation here?
  Phase 2+ ML models are trained on these fields. A single malformed
  timestamp or missing src_entity in training data creates silent bugs
  that are extremely hard to debug in a trained model. We pay the cost of
  validation noise at ingest time, not at inference time.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class EventType(StrEnum):
    """
    Normalised event category.

    WHY an Enum, not a free string?
      Sigma rules and detection logic match on event_type. Free strings let
      typos ('logon' vs 'Logon') silently break rule matches. An enum makes
      invalid categories a hard error at ingest time.

    Categories are chosen to be source-agnostic — they represent *what
    happened*, not which Windows EventID triggered it.
    """

    # Authentication events
    logon = "logon"
    """A successful authentication / session creation."""

    logon_failed = "logon_failed"
    """A failed authentication attempt — high signal for brute-force / pass-the-hash."""

    kerberos_auth = "kerberos_auth"
    """Kerberos TGT/TGS request — needed for pass-the-ticket / kerberoasting detection."""

    # Process events
    process_create = "process_create"
    """A new process was spawned — core signal for lateral movement via PsExec / WMI."""

    # Network events
    network_connection = "network_connection"
    """An outbound or inbound network connection — used for graph edge construction."""

    # Host events
    service_install = "service_install"
    """A Windows service was installed — common persistence / lateral-movement technique."""

    file_access = "file_access"
    """File read/write/delete — used to detect credential dumping (LSASS reads etc.)."""

    # Catch-all
    other = "other"
    """
    Events that don't fit the above categories but must not be dropped.
    Detection rules should not match on 'other' — they go into extra for
    future categorisation.
    """


class CanonicalEvent(BaseModel):
    """
    The single normalised representation of any security event in GhostRoute.

    Every adapter must produce CanonicalEvent objects. Every downstream
    phase consumes CanonicalEvent objects. This is the only model both sides
    agree on.

    Field docstrings explain WHY each field exists in the pipeline context,
    not just what it stores.
    """

    model_config = ConfigDict(
        extra="forbid",  # any field not listed here must go into `extra`, never silently attach
        frozen=False,  # events may be enriched in-place by Phase 2 (feature engineering)
    )

    # ------------------------------------------------------------------
    # Identity
    # ------------------------------------------------------------------
    event_id: str = Field(
        default_factory=lambda: str(uuid.uuid4()),
        description=(
            "Globally unique identifier for this canonical event. "
            "Generated as UUID4 if the source does not provide one. "
            "WHY: The graph engine uses this as a stable node/edge key. "
            "The evidence layer uses it to link alerts back to raw records."
        ),
    )

    raw_event_id: str | None = Field(
        default=None,
        description=(
            "The original event identifier from the source system (e.g. "
            "Windows EventRecordID, LANL line number). "
            "WHY: Needed for forensic traceability — an analyst following up "
            "on an alert must be able to locate the original raw record."
        ),
    )

    # ------------------------------------------------------------------
    # Time
    # ------------------------------------------------------------------
    timestamp: datetime = Field(
        description=(
            "Event time in UTC, timezone-aware. Required. "
            "WHY: Timeline reconstruction requires all events to share the "
            "same reference frame. Naive datetimes are rejected at ingest "
            "to prevent silent timezone bugs in sequence analysis."
        ),
    )

    # ------------------------------------------------------------------
    # Provenance
    # ------------------------------------------------------------------
    source_type: str = Field(
        description=(
            "Which adapter produced this event. "
            "WHY: Needed by the evidence layer to reconstruct the audit "
            "trail ('this alert was triggered by an EVTX logon event'). "
            "Also used to gate technique_label — only certain sources "
            "provide ground-truth labels."
        ),
    )

    # ------------------------------------------------------------------
    # Entities (graph nodes)
    # ------------------------------------------------------------------
    src_entity: str = Field(
        description=(
            "Source host, account, or service principal — the actor. "
            "WHY: Every graph edge in Phase 4 has a source node. This field "
            "is that node. Lateral movement is detected by chaining these "
            "edges into paths."
        ),
    )

    dst_entity: str | None = Field(
        default=None,
        description=(
            "Destination host or account — the target. "
            "WHY: Graph edge endpoint. Network connections and remote logons "
            "always have a dst_entity; local events (e.g. local process "
            "creation) may not."
        ),
    )

    # ------------------------------------------------------------------
    # Session context
    # ------------------------------------------------------------------
    logon_id: str | None = Field(
        default=None,
        description=(
            "Session / logon ID from the source system (e.g. Windows LogonId "
            "0x3e7). "
            "WHY: The reconstruction engine links process-creation events to "
            "the logon session that spawned them. Without this, we cannot "
            "chain 'attacker authenticates → runs process' across event types."
        ),
    )

    # ------------------------------------------------------------------
    # Process context
    # ------------------------------------------------------------------
    process_name: str | None = Field(
        default=None,
        description=(
            "Name or path of the process involved in this event. "
            "WHY: Sigma detection rules match on process names (e.g. "
            "psexec.exe, wmiexec.py). Feature engineering extracts "
            "executable reputation from this field."
        ),
    )

    parent_process: str | None = Field(
        default=None,
        description=(
            "Name or path of the parent process. "
            "WHY: Parent-child process chains are a primary lateral-movement "
            "signal (e.g. svchost.exe spawning cmd.exe is anomalous). "
            "The graph engine creates 'spawned_by' edges from this field."
        ),
    )

    command_line: str | None = Field(
        default=None,
        description=(
            "Full command-line string used to launch the process. "
            "WHY: Command-line arguments contain the most granular attacker "
            "intent signal. Sigma rules, NLP features, and LightGBM all "
            "use this field. Must be preserved verbatim, not normalised."
        ),
    )

    # ------------------------------------------------------------------
    # Detection labels
    # ------------------------------------------------------------------
    technique_label: str | None = Field(
        default=None,
        description=(
            "MITRE ATT&CK technique ID or description if the source "
            "provides ground-truth labels (e.g. LANL redteam.txt attack "
            "labels, Mordor scenario metadata). Null for unlabelled data. "
            "WHY: This is the training signal for supervised ML models in "
            "Phase 3. It is the *only* field that carries ground truth — "
            "nothing downstream should infer labels from other fields."
        ),
    )

    # ------------------------------------------------------------------
    # Event classification
    # ------------------------------------------------------------------
    event_type: EventType = Field(
        description=(
            "Normalised event category from the EventType enum. "
            "WHY: Sigma rules and detection logic match exclusively on "
            "event_type, not on source-specific event IDs. This is the "
            "key abstraction that makes detection source-agnostic."
        ),
    )

    # ------------------------------------------------------------------
    # Overflow bucket
    # ------------------------------------------------------------------
    extra: dict[str, Any] = Field(
        default_factory=dict,
        description=(
            "Source-specific fields that do not map cleanly to canonical "
            "fields. Preserved verbatim but not relied upon by any "
            "downstream phase. "
            "WHY: Dropping unmapped fields loses forensic context. Storing "
            "them here lets an analyst inspect original raw data without "
            "requiring re-ingestion, while keeping the schema strict."
        ),
    )

    # ------------------------------------------------------------------
    # Validators
    # ------------------------------------------------------------------
    @field_validator("timestamp")
    @classmethod
    def require_utc_aware(cls, v: datetime) -> datetime:
        """
        Reject naive datetimes (those without tzinfo).

        WHY: Naive datetimes silently break timeline reconstruction when
        events from different sources are merged. All times must be
        UTC-aware before entering the canonical schema so that Phase 4's
        graph engine can sort events by absolute time without guessing
        timezone offsets.
        """
        if v.tzinfo is None:
            raise ValueError(
                f"timestamp must be timezone-aware (got naive datetime: {v!r}). "
                "Convert to UTC before creating a CanonicalEvent: "
                "datetime.replace(tzinfo=timezone.utc) or "
                "dateutil.parser.parse(...).astimezone(timezone.utc)"
            )
        return v.astimezone(UTC)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    def to_jsonl_line(self) -> str:
        """
        Serialise to a single JSON line (no trailing newline).
        Used by the pipeline to write JSONL output files.
        """
        return self.model_dump_json()

    @classmethod
    def from_jsonl_line(cls, line: str) -> CanonicalEvent:
        """
        Deserialise from a single JSON line.
        Used by downstream phases to read JSONL produced by this phase.
        """
        return cls.model_validate_json(line)
