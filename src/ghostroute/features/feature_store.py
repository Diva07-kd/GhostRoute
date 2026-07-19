"""
GhostRoute — Stateful Feature Store
=====================================
Persists per-entity behavioral statistics across ingestion runs using SQLite.

Unlike the ephemeral in-memory EntityProfileStore (which resets on each run),
the FeatureStore:
  - Survives between server restarts
  - Improves baseline quality over time as more events are ingested
  - Provides a queryable history of risk scores and alert counts

Schema:
  Table: entity_stats
    entity_id TEXT PRIMARY KEY
    entity_type TEXT
    total_events INTEGER
    alert_count INTEGER
    risk_score_ema REAL         -- exponential moving average of confidence scores
    last_seen TEXT              -- ISO timestamp
    first_seen TEXT
    login_hour_hist TEXT        -- JSON list of 24 ints
    day_of_week_hist TEXT       -- JSON list of 7 ints
    known_dst_entities TEXT     -- JSON list of strings
    known_processes TEXT        -- JSON list of strings

  Table: alert_history
    alert_id TEXT PRIMARY KEY
    entity_id TEXT
    timestamp TEXT
    confidence_score REAL
    alert_level TEXT
    kill_chain_stage TEXT
    rule_matches TEXT           -- JSON list

Usage:
    store = FeatureStore(Path("features/store.db"))
    store.update_from_detection(event, detection_result)
    profile = store.get_entity_profile("alice")
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

import structlog

if TYPE_CHECKING:
    from ghostroute.detection.schema import DetectionResult
    from ghostroute.schema.canonical_event import CanonicalEvent

log = structlog.get_logger(__name__)

# DDL — SQLite tables
_DDL = """
CREATE TABLE IF NOT EXISTS entity_stats (
    entity_id          TEXT PRIMARY KEY,
    entity_type        TEXT DEFAULT 'unknown',
    total_events       INTEGER DEFAULT 0,
    alert_count        INTEGER DEFAULT 0,
    risk_score_ema     REAL DEFAULT 0.0,
    last_seen          TEXT,
    first_seen         TEXT,
    login_hour_hist    TEXT DEFAULT '[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]',
    day_of_week_hist   TEXT DEFAULT '[0,0,0,0,0,0,0]',
    known_dst_entities TEXT DEFAULT '[]',
    known_processes    TEXT DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS alert_history (
    alert_id           TEXT PRIMARY KEY,
    entity_id          TEXT,
    timestamp          TEXT,
    confidence_score   REAL,
    alert_level        TEXT,
    kill_chain_stage   TEXT,
    rule_matches       TEXT,
    FOREIGN KEY(entity_id) REFERENCES entity_stats(entity_id)
);

CREATE INDEX IF NOT EXISTS idx_alert_entity ON alert_history(entity_id);
CREATE INDEX IF NOT EXISTS idx_alert_ts ON alert_history(timestamp);
"""

_EMA_ALPHA = 0.3  # Exponential moving average decay factor


class FeatureStore:
    """
    SQLite-backed feature store for entity behavioral profiles.

    Thread-safety: each call acquires and releases the SQLite connection.
    For high-throughput use, create one instance per thread.

    Parameters
    ----------
    db_path: path to the SQLite database file (created if not exists)
    """

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    @contextmanager
    def _conn(self):
        """Context manager for a SQLite connection."""
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_db(self) -> None:
        """Create tables if they don't exist."""
        with self._conn() as conn:
            conn.executescript(_DDL)
        log.debug("feature_store_initialized", path=str(self.db_path))

    # ------------------------------------------------------------------
    # Update from ingestion
    # ------------------------------------------------------------------

    def update_from_event(self, event: "CanonicalEvent") -> None:
        """
        Update entity profile stats from a CanonicalEvent.
        Call this for EVERY ingested event to build the behavioral baseline.
        """
        entity_id = event.src_entity or "unknown"
        ts = event.timestamp.isoformat()

        with self._conn() as conn:
            # Upsert entity record
            row = conn.execute(
                "SELECT * FROM entity_stats WHERE entity_id = ?", (entity_id,)
            ).fetchone()

            if row is None:
                # First time seeing this entity
                hour_hist = [0] * 24
                dow_hist = [0] * 7
                hour_hist[event.timestamp.hour] += 1
                dow_hist[event.timestamp.weekday()] += 1
                dst_set = [event.dst_entity] if event.dst_entity else []
                proc_set = [event.process_name] if event.process_name else []

                conn.execute(
                    """INSERT INTO entity_stats
                       (entity_id, total_events, last_seen, first_seen,
                        login_hour_hist, day_of_week_hist, known_dst_entities, known_processes)
                       VALUES (?,1,?,?,?,?,?,?)""",
                    (
                        entity_id, ts, ts,
                        json.dumps(hour_hist),
                        json.dumps(dow_hist),
                        json.dumps(dst_set),
                        json.dumps(proc_set),
                    ),
                )
            else:
                hour_hist = json.loads(row["login_hour_hist"])
                dow_hist = json.loads(row["day_of_week_hist"])
                dst_set = json.loads(row["known_dst_entities"])
                proc_set = json.loads(row["known_processes"])

                hour_hist[event.timestamp.hour] += 1
                dow_hist[event.timestamp.weekday()] += 1
                if event.dst_entity and event.dst_entity not in dst_set:
                    dst_set.append(event.dst_entity)
                    dst_set = dst_set[-200:]  # cap at 200 entries
                if event.process_name and event.process_name not in proc_set:
                    proc_set.append(event.process_name.lower())
                    proc_set = proc_set[-200:]

                conn.execute(
                    """UPDATE entity_stats SET
                       total_events = total_events + 1,
                       last_seen = ?,
                       login_hour_hist = ?,
                       day_of_week_hist = ?,
                       known_dst_entities = ?,
                       known_processes = ?
                       WHERE entity_id = ?""",
                    (ts, json.dumps(hour_hist), json.dumps(dow_hist),
                     json.dumps(dst_set), json.dumps(proc_set), entity_id),
                )

    def update_from_detection(
        self, event: "CanonicalEvent", result: "DetectionResult"
    ) -> None:
        """
        Update entity profile and alert history from a DetectionResult.
        Call this for FLAGGED events after the detection engine runs.
        """
        entity_id = event.src_entity or "unknown"
        ts = event.timestamp.isoformat()
        confidence = result.confidence_score

        with self._conn() as conn:
            # Update EMA risk score and alert count
            row = conn.execute(
                "SELECT risk_score_ema, alert_count FROM entity_stats WHERE entity_id = ?",
                (entity_id,),
            ).fetchone()

            if row is None:
                new_ema = confidence
                new_alert_count = 1 if result.is_flagged else 0
                conn.execute(
                    """INSERT OR IGNORE INTO entity_stats
                       (entity_id, risk_score_ema, alert_count)
                       VALUES (?,?,?)""",
                    (entity_id, new_ema, new_alert_count),
                )
            else:
                old_ema = row["risk_score_ema"] or 0.0
                new_ema = _EMA_ALPHA * confidence + (1 - _EMA_ALPHA) * old_ema
                new_alert_count = (row["alert_count"] or 0) + (1 if result.is_flagged else 0)
                conn.execute(
                    """UPDATE entity_stats SET
                       risk_score_ema = ?,
                       alert_count = ?
                       WHERE entity_id = ?""",
                    (new_ema, new_alert_count, entity_id),
                )

            # Record alert history entry
            if result.is_flagged:
                rule_match_ids = [rm.rule_id for rm in result.rule_matches]
                conn.execute(
                    """INSERT INTO alert_history
                       (alert_id, entity_id, timestamp, confidence_score,
                        alert_level, kill_chain_stage, rule_matches)
                       VALUES (?,?,?,?,?,?,?)""",
                    (
                        str(uuid.uuid4()), entity_id, ts,
                        confidence,
                        "HIGH" if confidence >= 0.65 else "MEDIUM",
                        result.kill_chain_stage or "Unknown",
                        json.dumps(rule_match_ids),
                    ),
                )

    # ------------------------------------------------------------------
    # Query API
    # ------------------------------------------------------------------

    def get_entity_profile(self, entity_id: str) -> dict[str, Any] | None:
        """Get full profile for an entity. Returns None if not found."""
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM entity_stats WHERE entity_id = ?", (entity_id,)
            ).fetchone()
            if row is None:
                return None
            data = dict(row)
            data["login_hour_hist"] = json.loads(data["login_hour_hist"])
            data["day_of_week_hist"] = json.loads(data["day_of_week_hist"])
            data["known_dst_entities"] = json.loads(data["known_dst_entities"])
            data["known_processes"] = json.loads(data["known_processes"])
            return data

    def get_entity_risk_score(self, entity_id: str) -> float:
        """Get the current EMA risk score for an entity (0.0 if unknown)."""
        with self._conn() as conn:
            row = conn.execute(
                "SELECT risk_score_ema FROM entity_stats WHERE entity_id = ?",
                (entity_id,),
            ).fetchone()
            return float(row["risk_score_ema"]) if row else 0.0

    def get_high_risk_entities(self, threshold: float = 0.5) -> list[dict[str, Any]]:
        """Return all entities whose EMA risk score exceeds the threshold."""
        with self._conn() as conn:
            rows = conn.execute(
                """SELECT entity_id, risk_score_ema, alert_count, last_seen
                   FROM entity_stats
                   WHERE risk_score_ema >= ?
                   ORDER BY risk_score_ema DESC""",
                (threshold,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_alert_history(
        self, entity_id: str, limit: int = 20
    ) -> list[dict[str, Any]]:
        """Get recent alert history for an entity."""
        with self._conn() as conn:
            rows = conn.execute(
                """SELECT * FROM alert_history
                   WHERE entity_id = ?
                   ORDER BY timestamp DESC
                   LIMIT ?""",
                (entity_id, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_total_entity_count(self) -> int:
        """Total number of unique entities tracked."""
        with self._conn() as conn:
            row = conn.execute("SELECT COUNT(*) FROM entity_stats").fetchone()
            return int(row[0]) if row else 0

    def get_stats(self) -> dict[str, Any]:
        """Return summary stats about the feature store."""
        with self._conn() as conn:
            entity_count = conn.execute("SELECT COUNT(*) FROM entity_stats").fetchone()[0]
            alert_count = conn.execute("SELECT COUNT(*) FROM alert_history").fetchone()[0]
            high_risk = conn.execute(
                "SELECT COUNT(*) FROM entity_stats WHERE risk_score_ema >= 0.5"
            ).fetchone()[0]
            return {
                "entity_count": entity_count,
                "alert_count": alert_count,
                "high_risk_entity_count": high_risk,
                "db_path": str(self.db_path),
            }
