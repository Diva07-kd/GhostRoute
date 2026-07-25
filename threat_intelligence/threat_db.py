"""
GhostRoute — Threat Knowledge Base
=====================================
Persistent SQLite-based Threat Intelligence repository.
Stores indicators, threat actors, campaigns, malware, CVEs, and relationships.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional
from datetime import datetime, UTC
import structlog
from functools import lru_cache

from threat_intelligence.models import (
    ThreatIndicator, ThreatActor, Campaign, MalwareFamily,
    IOCRelationship, ThreatIntelRecord, ReputationScore
)

log = structlog.get_logger(__name__)


class ThreatKnowledgeBase:
    """
    Persistent SQLite storage layer for GhostRoute's Threat Intelligence.
    Provides FTS indexing and schema enforcement.
    """

    def __init__(self, db_path: str | Path | None = None) -> None:
        if db_path is None:
            home = Path.home()
            self.db_path = home / ".ghostroute" / "threat.db"
        else:
            self.db_path = Path(db_path)

        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._get_connection() as conn:
            # 1. Indicators table
            conn.execute("""
                CREATE TABLE IF NOT EXISTS indicators (
                    id TEXT PRIMARY KEY,
                    ioc_type TEXT NOT NULL,
                    ioc_value TEXT NOT NULL UNIQUE,
                    confidence REAL NOT NULL,
                    risk_score REAL NOT NULL,
                    source_providers TEXT,
                    first_seen TEXT,
                    last_seen TEXT,
                    last_updated TEXT,
                    expires TEXT,
                    ttl INTEGER,
                    tags TEXT,
                    original_id TEXT,
                    feed_version TEXT,
                    retrieved_time TEXT,
                    license TEXT,
                    related_techniques TEXT,
                    related_malware TEXT,
                    related_actors TEXT,
                    related_campaigns TEXT
                )
            """)

            # 2. Vulnerabilities table
            conn.execute("""
                CREATE TABLE IF NOT EXISTS vulnerabilities (
                    cve_id TEXT PRIMARY KEY,
                    cvss REAL,
                    epss REAL,
                    cisa_kev INTEGER,
                    description TEXT,
                    publish_time TEXT
                )
            """)

            # 3. Threat Actors table
            conn.execute("""
                CREATE TABLE IF NOT EXISTS threat_actors (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL UNIQUE,
                    description TEXT,
                    aliases TEXT,
                    techniques TEXT,
                    first_seen TEXT,
                    last_seen TEXT
                )
            """)

            # 4. Campaigns table
            conn.execute("""
                CREATE TABLE IF NOT EXISTS campaigns (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL UNIQUE,
                    description TEXT,
                    aliases TEXT,
                    techniques TEXT,
                    first_seen TEXT,
                    last_seen TEXT
                )
            """)

            # 5. Malware Families table
            conn.execute("""
                CREATE TABLE IF NOT EXISTS malware (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL UNIQUE,
                    description TEXT,
                    aliases TEXT,
                    techniques TEXT
                )
            """)

            # 6. Relationships table
            conn.execute("""
                CREATE TABLE IF NOT EXISTS relationships (
                    id TEXT PRIMARY KEY,
                    source_ref TEXT NOT NULL,
                    target_ref TEXT NOT NULL,
                    relationship_type TEXT NOT NULL,
                    description TEXT
                )
            """)

            # Indexes for optimization
            conn.execute("CREATE INDEX IF NOT EXISTS idx_indicators_value ON indicators(ioc_value)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_indicators_type ON indicators(ioc_type)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_relations_source ON relationships(source_ref)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_relations_target ON relationships(target_ref)")
            conn.commit()

    def clear(self) -> None:
        """Purge all intelligence tables."""
        with self._get_connection() as conn:
            conn.execute("DELETE FROM indicators")
            conn.execute("DELETE FROM vulnerabilities")
            conn.execute("DELETE FROM threat_actors")
            conn.execute("DELETE FROM campaigns")
            conn.execute("DELETE FROM malware")
            conn.execute("DELETE FROM relationships")
            conn.commit()
            
    # --- WRITE INTERFACES ---

    def save_indicator(self, indicator: ThreatIndicator) -> None:
        with self._get_connection() as conn:
            conn.execute("""
                INSERT INTO indicators (
                    id, ioc_type, ioc_value, confidence, risk_score, source_providers,
                    first_seen, last_seen, last_updated, expires, ttl, tags, original_id,
                    feed_version, retrieved_time, license, related_techniques,
                    related_malware, related_actors, related_campaigns
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ioc_value) DO UPDATE SET
                    confidence = excluded.confidence,
                    risk_score = excluded.risk_score,
                    source_providers = excluded.source_providers,
                    last_seen = excluded.last_seen,
                    last_updated = excluded.last_updated,
                    tags = excluded.tags,
                    related_techniques = excluded.related_techniques,
                    related_malware = excluded.related_malware,
                    related_actors = excluded.related_actors,
                    related_campaigns = excluded.related_campaigns
            """, (
                indicator.id,
                indicator.ioc_type,
                indicator.ioc_value,
                indicator.confidence,
                indicator.risk_score,
                json.dumps(indicator.source_providers),
                indicator.first_seen,
                indicator.last_seen,
                indicator.last_updated,
                indicator.expires,
                indicator.ttl,
                json.dumps(indicator.tags),
                indicator.original_id,
                indicator.feed_version,
                indicator.retrieved_time,
                indicator.license,
                json.dumps(indicator.related_techniques),
                json.dumps(indicator.related_malware),
                json.dumps(indicator.related_actors),
                json.dumps(indicator.related_campaigns)
            ))
            conn.commit()

    def save_vulnerability(self, cve_id: str, cvss: float, epss: float, cisa_kev: bool, description: str, publish_time: str | None = None) -> None:
        with self._get_connection() as conn:
            conn.execute("""
                INSERT INTO vulnerabilities (cve_id, cvss, epss, cisa_kev, description, publish_time)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(cve_id) DO UPDATE SET
                    cvss = excluded.cvss,
                    epss = excluded.epss,
                    cisa_kev = excluded.cisa_kev,
                    description = excluded.description
            """, (cve_id, cvss, epss, 1 if cisa_kev else 0, description, publish_time))
            conn.commit()

    def save_actor(self, actor: ThreatActor) -> None:
        with self._get_connection() as conn:
            conn.execute("""
                INSERT INTO threat_actors (id, name, description, aliases, techniques, first_seen, last_seen)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    description = excluded.description,
                    aliases = excluded.aliases,
                    techniques = excluded.techniques
            """, (
                actor.id,
                actor.name,
                actor.description,
                json.dumps(actor.aliases),
                json.dumps(actor.techniques),
                actor.first_seen,
                actor.last_seen
            ))
            conn.commit()

    def save_campaign(self, campaign: Campaign) -> None:
        with self._get_connection() as conn:
            conn.execute("""
                INSERT INTO campaigns (id, name, description, aliases, techniques, first_seen, last_seen)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    description = excluded.description,
                    aliases = excluded.aliases,
                    techniques = excluded.techniques
            """, (
                campaign.id,
                campaign.name,
                campaign.description,
                json.dumps(campaign.aliases),
                json.dumps(campaign.techniques),
                campaign.first_seen,
                campaign.last_seen
            ))
            conn.commit()

    def save_malware(self, malware: MalwareFamily) -> None:
        with self._get_connection() as conn:
            conn.execute("""
                INSERT INTO malware (id, name, description, aliases, techniques)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    description = excluded.description,
                    aliases = excluded.aliases,
                    techniques = excluded.techniques
            """, (
                malware.id,
                malware.name,
                malware.description,
                json.dumps(malware.aliases),
                json.dumps(malware.techniques)
            ))
            conn.commit()

    def save_relationship(self, rel: IOCRelationship) -> None:
        with self._get_connection() as conn:
            conn.execute("""
                INSERT INTO relationships (id, source_ref, target_ref, relationship_type, description)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    description = excluded.description
            """, (rel.id, rel.source_ref, rel.target_ref, rel.relationship_type, rel.description))
            conn.commit()

    # --- READ INTERFACES WITH LRU CACHING ---

    def get_indicator(self, value: str) -> Optional[ThreatIndicator]:
        # Perform db lookup
        with self._get_connection() as conn:
            row = conn.execute("SELECT * FROM indicators WHERE ioc_value = ?", (value.lower().strip(),)).fetchone()
            if not row:
                return None
            return ThreatIndicator(
                id=row["id"],
                ioc_type=row["ioc_type"],
                ioc_value=row["ioc_value"],
                confidence=row["confidence"],
                risk_score=row["risk_score"],
                source_providers=json.loads(row["source_providers"] or "[]"),
                first_seen=row["first_seen"],
                last_seen=row["last_seen"],
                last_updated=row["last_updated"],
                expires=row["expires"],
                ttl=row["ttl"],
                tags=json.loads(row["tags"] or "[]"),
                original_id=row["original_id"],
                feed_version=row["feed_version"],
                retrieved_time=row["retrieved_time"],
                license=row["license"],
                related_techniques=json.loads(row["related_techniques"] or "[]"),
                related_malware=json.loads(row["related_malware"] or "[]"),
                related_actors=json.loads(row["related_actors"] or "[]"),
                related_campaigns=json.loads(row["related_campaigns"] or "[]")
            )

    def get_vulnerability(self, cve_id: str) -> Optional[Dict[str, Any]]:
        with self._get_connection() as conn:
            row = conn.execute("SELECT * FROM vulnerabilities WHERE cve_id = ?", (cve_id.upper().strip(),)).fetchone()
            if not row:
                return None
            return dict(row)

    def get_actor_by_name(self, name: str) -> Optional[ThreatActor]:
        with self._get_connection() as conn:
            row = conn.execute("SELECT * FROM threat_actors WHERE name = ?", (name,)).fetchone()
            if not row:
                return None
            return ThreatActor(
                id=row["id"],
                name=row["name"],
                description=row["description"],
                aliases=json.loads(row["aliases"] or "[]"),
                techniques=json.loads(row["techniques"] or "[]"),
                first_seen=row["first_seen"],
                last_seen=row["last_seen"]
            )

    def get_malware_by_name(self, name: str) -> Optional[MalwareFamily]:
        with self._get_connection() as conn:
            row = conn.execute("SELECT * FROM malware WHERE name = ?", (name,)).fetchone()
            if not row:
                return None
            return MalwareFamily(
                id=row["id"],
                name=row["name"],
                description=row["description"],
                aliases=json.loads(row["aliases"] or "[]"),
                techniques=json.loads(row["techniques"] or "[]")
            )

    def get_campaign_by_name(self, name: str) -> Optional[Campaign]:
        with self._get_connection() as conn:
            row = conn.execute("SELECT * FROM campaigns WHERE name = ?", (name,)).fetchone()
            if not row:
                return None
            return Campaign(
                id=row["id"],
                name=row["name"],
                description=row["description"],
                aliases=json.loads(row["aliases"] or "[]"),
                techniques=json.loads(row["techniques"] or "[]"),
                first_seen=row["first_seen"],
                last_seen=row["last_seen"]
            )

    def search_actors(self, query: str) -> List[ThreatActor]:
        """Search threat actors by FTS pattern matching on name or aliases."""
        with self._get_connection() as conn:
            # Simple wildcard FTS fallback
            pattern = f"%{query}%"
            rows = conn.execute(
                "SELECT * FROM threat_actors WHERE name LIKE ? OR aliases LIKE ?",
                (pattern, pattern)
            ).fetchall()
            return [
                ThreatActor(
                    id=row["id"],
                    name=row["name"],
                    description=row["description"],
                    aliases=json.loads(row["aliases"] or "[]"),
                    techniques=json.loads(row["techniques"] or "[]"),
                    first_seen=row["first_seen"],
                    last_seen=row["last_seen"]
                ) for row in rows
            ]

    def search_malware(self, query: str) -> List[MalwareFamily]:
        with self._get_connection() as conn:
            pattern = f"%{query}%"
            rows = conn.execute(
                "SELECT * FROM malware WHERE name LIKE ? OR aliases LIKE ?",
                (pattern, pattern)
            ).fetchall()
            return [
                MalwareFamily(
                    id=row["id"],
                    name=row["name"],
                    description=row["description"],
                    aliases=json.loads(row["aliases"] or "[]"),
                    techniques=json.loads(row["techniques"] or "[]")
                ) for row in rows
            ]

    def search_campaigns(self, query: str) -> List[Campaign]:
        with self._get_connection() as conn:
            pattern = f"%{query}%"
            rows = conn.execute(
                "SELECT * FROM campaigns WHERE name LIKE ? OR aliases LIKE ?",
                (pattern, pattern)
            ).fetchall()
            return [
                Campaign(
                    id=row["id"],
                    name=row["name"],
                    description=row["description"],
                    aliases=json.loads(row["aliases"] or "[]"),
                    techniques=json.loads(row["techniques"] or "[]"),
                    first_seen=row["first_seen"],
                    last_seen=row["last_seen"]
                ) for row in rows
            ]

    def list_relationships(self, source_ref: str) -> List[IOCRelationship]:
        with self._get_connection() as conn:
            rows = conn.execute("SELECT * FROM relationships WHERE source_ref = ?", (source_ref,)).fetchall()
            return [
                IOCRelationship(
                    id=row["id"],
                    source_ref=row["source_ref"],
                    target_ref=row["target_ref"],
                    relationship_type=row["relationship_type"],
                    description=row["description"]
                ) for row in rows
            ]

    def get_stats(self) -> Dict[str, int]:
        with self._get_connection() as conn:
            return {
                "indicators": conn.execute("SELECT COUNT(*) FROM indicators").fetchone()[0],
                "vulnerabilities": conn.execute("SELECT COUNT(*) FROM vulnerabilities").fetchone()[0],
                "threat_actors": conn.execute("SELECT COUNT(*) FROM threat_actors").fetchone()[0],
                "campaigns": conn.execute("SELECT COUNT(*) FROM campaigns").fetchone()[0],
                "malware": conn.execute("SELECT COUNT(*) FROM malware").fetchone()[0],
                "relationships": conn.execute("SELECT COUNT(*) FROM relationships").fetchone()[0],
            }
