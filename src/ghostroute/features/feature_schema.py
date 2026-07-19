"""
GhostRoute — Feature Vector Schema (Phase 2)
=============================================
`FeatureVector` is the output contract of the Feature Engineering phase and
the *input* contract for every downstream stage (Detection Engine, Graph Engine).

Design principle: same strict discipline as Phase 1's CanonicalEvent.
  - `extra="forbid"` — no silent field drift
  - `event_id` is the join key back to the source CanonicalEvent
  - All features are computed **causally** — only from events that occurred
    strictly before the current event. See entity_profile.py for the
    read-before-write invariant that enforces this.

Field naming convention
-----------------------
  *_prior_count  — count of occurrences BEFORE this event (excludes current)
  *_is_novel     — True if the prior count is zero (first-ever observation)
  *_for_src_entity — scoped to the source entity (not global)
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class FeatureVector(BaseModel):
    """
    Behavioural feature representation of a single CanonicalEvent.

    Every field in this model is either:
      (a) a passthrough from CanonicalEvent (for joining / evaluation), or
      (b) a feature computed causally from the EntityProfileStore state
          at the time the event was processed.

    IMPORTANT: Do NOT add features that depend on global dataset statistics
    computed over the entire file. All features must be derivable from the
    running state accumulated up to (but not including) the current event.
    Any violation of this is a lookahead-leakage bug that will silently
    corrupt model evaluation metrics.
    """

    model_config = ConfigDict(
        extra="forbid",
        frozen=False,
    )

    # ------------------------------------------------------------------
    # Join key + passthroughs (no computation — copied from CanonicalEvent)
    # ------------------------------------------------------------------
    event_id: str = Field(
        description=(
            "Join key back to the source CanonicalEvent. "
            "Phase 3 uses this to pair FeatureVector rows with CanonicalEvent "
            "rows when assembling the training dataframe."
        )
    )

    timestamp: datetime = Field(
        description=(
            "UTC-aware event time. Passthrough from CanonicalEvent. "
            "Required by Phase 3 for train/test temporal splits."
        )
    )

    src_entity: str = Field(
        description="Source entity. Passthrough — used as a group-by key for evaluation."
    )

    dst_entity: str | None = Field(
        default=None,
        description="Destination entity. Passthrough — used as a group-by key for evaluation.",
    )

    event_type: str = Field(
        description="Normalised event category from EventType enum. Passthrough."
    )

    # ------------------------------------------------------------------
    # **LABEL PASSTHROUGH — READ THIS BEFORE TOUCHING THIS FIELD**
    # ------------------------------------------------------------------
    technique_label: str | None = Field(
        default=None,
        description=(
            "**Ground-truth MITRE ATT&CK technique label. PASSTHROUGH ONLY.**\n\n"
            "**WARNING: This field MUST NEVER be read by any feature computation "
            "function. It is the target variable (y), not an input feature (X). "
            "A feature function that reads technique_label to compute any other "
            "field is a label-leakage bug — it will produce artificially perfect "
            "precision/recall during evaluation and completely wrong results in "
            "production. Treat this field as if it is write-once and sealed.**\n\n"
            "WHY it is here at all: downstream evaluation code in Phase 3 needs "
            "to join features with labels in a single row. Carrying the label "
            "through as a passthrough is safer than a second join that could "
            "introduce row-alignment bugs."
        ),
    )

    # ------------------------------------------------------------------
    # Temporal features (pure functions of timestamp — no entity state)
    # ------------------------------------------------------------------
    hour_of_day: int = Field(
        ge=0,
        le=23,
        description=(
            "UTC hour of the event (0–23). "
            "WHY: Attack patterns often show off-hours clustering. "
            "Phase 3 models use this as a cyclical feature."
        ),
    )

    day_of_week: int = Field(
        ge=0,
        le=6,
        description=(
            "Day of week (0=Monday … 6=Sunday), derived from UTC timestamp. "
            "WHY: Lateral movement on weekends when staff are absent is a known "
            "attacker pattern."
        ),
    )

    is_off_hours: bool = Field(
        description=(
            "True if the event occurred outside the configured business-hours window. "
            "The window is a config value (default 08:00–18:00 UTC), NOT a hardcoded "
            "constant, because 'off hours' is environment-dependent. "
            "WHY: Off-hours events from interactive accounts are high-signal anomalies."
        )
    )

    seconds_since_last_event_for_src_entity: float | None = Field(
        default=None,
        description=(
            "Seconds elapsed since the previous event for this src_entity, "
            "computed over the causally-seen history. "
            "None for the first-ever observed event for this entity — "
            "this is expected and must not be imputed to zero (zero would imply "
            "an instantaneous previous event, which is factually wrong). "
            "WHY: Rapid inter-event timing from one account is a sign of "
            "automated lateral-movement tooling."
        ),
    )

    # ------------------------------------------------------------------
    # Frequency / novelty features (from EntityProfileStore — causal)
    # ------------------------------------------------------------------
    src_dst_pair_prior_count: int = Field(
        ge=0,
        description=(
            "Number of times this exact (src_entity, dst_entity) pair appeared "
            "in the history BEFORE this event. "
            "0 means this is the first time this pair has been observed. "
            "WHY: Never-before-seen (src, dst) pairs are the primary novelty "
            "signal for lateral-movement detection — an account connecting to a "
            "host it has never touched is anomalous."
        ),
    )

    src_dst_pair_is_novel: bool = Field(
        description=(
            "True if src_dst_pair_prior_count == 0. "
            "Derived field, but kept explicit because detection rules prefer "
            "boolean conditions over threshold comparisons on raw counts."
        )
    )

    process_prior_count_for_src_entity: int | None = Field(
        default=None,
        ge=0,
        description=(
            "Number of times this process_name has been seen for this src_entity "
            "BEFORE this event. "
            "None when the source CanonicalEvent has no process_name. "
            "WHY: Rare processes (psexec, mimikatz) seen for the first time on "
            "an account are high-priority signals. This count enables rarity scoring "
            "in Phase 3 without hardcoding process names."
        ),
    )

    dst_entity_fanout_for_src_entity: int = Field(
        ge=0,
        description=(
            "Count of DISTINCT destination entities that src_entity has reached "
            "in the causal history BEFORE this event. "
            "WHY: Rapid fan-out from a single account to many hosts is the "
            "defining graph signature of lateral movement. This scalar exposes "
            "that signal to Phase 3 before the graph is built in Phase 4."
        ),
    )

    event_type_prior_count_for_src_entity: int = Field(
        ge=0,
        description=(
            "Number of times this event_type has occurred for this src_entity "
            "BEFORE this event. "
            "WHY: An account that has never generated a kerberos_auth event "
            "suddenly doing so is anomalous even if the account itself is known."
        ),
    )

    # ------------------------------------------------------------------
    # Serialisation helpers (same pattern as CanonicalEvent)
    # ------------------------------------------------------------------
    def to_jsonl_line(self) -> str:
        """Serialise to a single JSON line (no trailing newline)."""
        return self.model_dump_json()

    @classmethod
    def from_jsonl_line(cls, line: str) -> FeatureVector:
        """Deserialise from a single JSON line."""
        return cls.model_validate_json(line)


class FeaturizeSummary(BaseModel):
    """
    Summary of a single featurize_file() run.

    Mirrored after Phase 1's IngestSummary for CLI consistency.
    """

    model_config = ConfigDict(extra="forbid")

    input_path: str
    output_path: str
    total_events: int = 0
    """Total CanonicalEvent records read from input."""

    labeled_events: int = 0
    """Events with a non-null technique_label — Phase 3 training set size estimate."""

    events_with_process: int = 0
    """Events that had a process_name — determines availability of process features."""

    processing_time_seconds: float = 0.0

    @property
    def label_coverage(self) -> float:
        """Fraction of events that have ground-truth labels."""
        if self.total_events == 0:
            return 0.0
        return self.labeled_events / self.total_events
