"""
GhostRoute — Canonical Rule Registry with SQLite Storage Backend
"""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from typing import Dict, List, Optional, Any
from .models import DetectionBundle, CanonicalRule, DetectionVersion


class DetectionObjectRegistry:
    """
    Thread-safe registry with a SQLite backend indexing parsed CanonicalRules by ID, provider, platform, tag, etc.
    """

    def __init__(self, db_path: Optional[str] = None):
        if db_path is None:
            cache_dir = Path(os.getenv("APPDATA", ".")) / "ghostroute"
            cache_dir.mkdir(parents=True, exist_ok=True)
            self.db_path = str(cache_dir / "rules.db")
        else:
            self.db_path = db_path
            
        self._init_db()

    def _get_conn(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self):
        conn = self._get_conn()
        try:
            with conn:
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS rules (
                        id TEXT PRIMARY KEY,
                        title TEXT NOT NULL,
                        description TEXT,
                        author TEXT,
                        provider TEXT NOT NULL,
                        version TEXT,
                        status TEXT,
                        severity TEXT,
                        level TEXT,
                        tags TEXT,
                        "references" TEXT,
                        mitre_techniques TEXT,
                        mitre_tactics TEXT,
                        platforms TEXT,
                        log_sources TEXT,
                        detection_logic TEXT NOT NULL,
                        conditions TEXT,
                        false_positives TEXT,
                        fields TEXT,
                        data_sources TEXT,
                        data_components TEXT,
                        required_telemetry TEXT,
                        dependencies TEXT,
                        related_rules TEXT,
                        rule_hash TEXT NOT NULL,
                        quality_score REAL,
                        correlation_id TEXT
                    )
                """)
                conn.execute("CREATE INDEX IF NOT EXISTS idx_rules_provider ON rules(provider)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_rules_severity ON rules(severity)")
                
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS rule_tags (
                        rule_id TEXT,
                        tag TEXT,
                        PRIMARY KEY(rule_id, tag),
                        FOREIGN KEY(rule_id) REFERENCES rules(id) ON DELETE CASCADE
                    )
                """)
                conn.execute("CREATE INDEX IF NOT EXISTS idx_rule_tags ON rule_tags(tag)")

                conn.execute("""
                    CREATE TABLE IF NOT EXISTS rule_techniques (
                        rule_id TEXT,
                        technique TEXT,
                        PRIMARY KEY(rule_id, technique),
                        FOREIGN KEY(rule_id) REFERENCES rules(id) ON DELETE CASCADE
                    )
                """)
                conn.execute("CREATE INDEX IF NOT EXISTS idx_rule_techniques ON rule_techniques(technique)")

                conn.execute("""
                    CREATE TABLE IF NOT EXISTS rule_platforms (
                        rule_id TEXT,
                        platform TEXT,
                        PRIMARY KEY(rule_id, platform),
                        FOREIGN KEY(rule_id) REFERENCES rules(id) ON DELETE CASCADE
                    )
                """)
                conn.execute("CREATE INDEX IF NOT EXISTS idx_rule_platforms ON rule_platforms(platform)")

                conn.execute("""
                    CREATE TABLE IF NOT EXISTS rule_log_sources (
                        rule_id TEXT,
                        log_source TEXT,
                        PRIMARY KEY(rule_id, log_source),
                        FOREIGN KEY(rule_id) REFERENCES rules(id) ON DELETE CASCADE
                    )
                """)
                conn.execute("CREATE INDEX IF NOT EXISTS idx_rule_log_sources ON rule_log_sources(log_source)")

                conn.execute("""
                    CREATE TABLE IF NOT EXISTS metadata (
                        key TEXT PRIMARY KEY,
                        value TEXT
                    )
                """)
        finally:
            conn.close()

    def _row_to_rule(self, row) -> CanonicalRule:
        return CanonicalRule(
            id=row["id"],
            title=row["title"],
            description=row["description"] or "",
            author=row["author"],
            provider=row["provider"],
            version=row["version"] or "1.0.0",
            status=row["status"] or "stable",
            severity=row["severity"] or "medium",
            level=row["level"],
            tags=json.loads(row["tags"]) if row["tags"] else [],
            references=json.loads(row["references"]) if row["references"] else [],
            mitre_techniques=json.loads(row["mitre_techniques"]) if row["mitre_techniques"] else [],
            mitre_tactics=json.loads(row["mitre_tactics"]) if row["mitre_tactics"] else [],
            platforms=json.loads(row["platforms"]) if row["platforms"] else [],
            log_sources=json.loads(row["log_sources"]) if row["log_sources"] else [],
            detection_logic=row["detection_logic"],
            conditions=json.loads(row["conditions"]) if row["conditions"] else [],
            false_positives=json.loads(row["false_positives"]) if row["false_positives"] else [],
            fields=json.loads(row["fields"]) if row["fields"] else [],
            data_sources=json.loads(row["data_sources"]) if row["data_sources"] else [],
            data_components=json.loads(row["data_components"]) if row["data_components"] else [],
            required_telemetry=json.loads(row["required_telemetry"]) if row["required_telemetry"] else [],
            dependencies=json.loads(row["dependencies"]) if row["dependencies"] else [],
            related_rules=json.loads(row["related_rules"]) if row["related_rules"] else [],
            rule_hash=row["rule_hash"],
            quality_score=row["quality_score"] or 0.0,
            correlation_id=row["correlation_id"]
        )

    def clear(self):
        conn = self._get_conn()
        try:
            with conn:
                conn.execute("DELETE FROM rule_tags")
                conn.execute("DELETE FROM rule_techniques")
                conn.execute("DELETE FROM rule_platforms")
                conn.execute("DELETE FROM rule_log_sources")
                conn.execute("DELETE FROM rules")
                conn.execute("DELETE FROM metadata")
        finally:
            conn.close()

    def register_rules(self, rules: List[CanonicalRule]):
        conn = self._get_conn()
        try:
            with conn:
                for r in rules:
                    conn.execute("""
                        INSERT OR REPLACE INTO rules (
                            id, title, description, author, provider, version, status, severity, level,
                            tags, "references", mitre_techniques, mitre_tactics, platforms, log_sources,
                            detection_logic, conditions, false_positives, fields, data_sources, data_components,
                            required_telemetry, dependencies, related_rules, rule_hash, quality_score, correlation_id
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """, (
                        r.id, r.title, r.description, r.author, r.provider, r.version, r.status, r.severity, r.level,
                        json.dumps(r.tags), json.dumps(r.references), json.dumps(r.mitre_techniques),
                        json.dumps(r.mitre_tactics), json.dumps(r.platforms), json.dumps(r.log_sources),
                        r.detection_logic, json.dumps(r.conditions), json.dumps(r.false_positives),
                        json.dumps(r.fields), json.dumps(r.data_sources), json.dumps(r.data_components),
                        json.dumps(r.required_telemetry), json.dumps(r.dependencies), json.dumps(r.related_rules),
                        r.rule_hash, r.quality_score, r.correlation_id
                    ))
                    
                    conn.execute("DELETE FROM rule_tags WHERE rule_id = ?", (r.id,))
                    for t in r.tags:
                        conn.execute("INSERT OR REPLACE INTO rule_tags (rule_id, tag) VALUES (?, ?)", (r.id, t.lower().strip()))
                        
                    conn.execute("DELETE FROM rule_techniques WHERE rule_id = ?", (r.id,))
                    for tech in r.mitre_techniques:
                        conn.execute("INSERT OR REPLACE INTO rule_techniques (rule_id, technique) VALUES (?, ?)", (r.id, tech.upper().strip()))

                    conn.execute("DELETE FROM rule_platforms WHERE rule_id = ?", (r.id,))
                    for plat in r.platforms:
                        conn.execute("INSERT OR REPLACE INTO rule_platforms (rule_id, platform) VALUES (?, ?)", (r.id, plat.lower().strip()))

                    conn.execute("DELETE FROM rule_log_sources WHERE rule_id = ?", (r.id,))
                    for src in r.log_sources:
                        conn.execute("INSERT OR REPLACE INTO rule_log_sources (rule_id, log_source) VALUES (?, ?)", (r.id, src.lower().strip()))
        finally:
            conn.close()

    def register_bundle(self, bundle: DetectionBundle):
        self.clear()
        self.register_rules(list(bundle.rules.values()))
        conn = self._get_conn()
        try:
            with conn:
                conn.execute("INSERT OR REPLACE INTO metadata (key, value) VALUES (?, ?)", ("version", bundle.version.version))
                conn.execute("INSERT OR REPLACE INTO metadata (key, value) VALUES (?, ?)", ("bundle_hash", bundle.version.bundle_hash or ""))
        finally:
            conn.close()

    def get_by_id(self, rule_id: str) -> Optional[CanonicalRule]:
        conn = self._get_conn()
        try:
            row = conn.execute("SELECT * FROM rules WHERE id = ?", (rule_id,)).fetchone()
            return self._row_to_rule(row) if row else None
        finally:
            conn.close()

    def get_by_provider(self, provider: str) -> List[CanonicalRule]:
        conn = self._get_conn()
        try:
            rows = conn.execute("SELECT * FROM rules WHERE provider = ?", (provider,)).fetchall()
            return [self._row_to_rule(r) for r in rows]
        finally:
            conn.close()

    def get_by_platform(self, platform: str) -> List[CanonicalRule]:
        conn = self._get_conn()
        try:
            rows = conn.execute("""
                SELECT r.* FROM rules r 
                JOIN rule_platforms p ON r.id = p.rule_id 
                WHERE p.platform = ?
            """, (platform.lower().strip(),)).fetchall()
            return [self._row_to_rule(r) for r in rows]
        finally:
            conn.close()

    def get_by_tag(self, tag: str) -> List[CanonicalRule]:
        conn = self._get_conn()
        try:
            rows = conn.execute("""
                SELECT r.* FROM rules r 
                JOIN rule_tags t ON r.id = t.rule_id 
                WHERE t.tag = ?
            """, (tag.lower().strip(),)).fetchall()
            return [self._row_to_rule(r) for r in rows]
        finally:
            conn.close()

    def get_by_severity(self, severity: str) -> List[CanonicalRule]:
        conn = self._get_conn()
        try:
            rows = conn.execute("SELECT * FROM rules WHERE severity = ?", (severity.lower().strip(),)).fetchall()
            return [self._row_to_rule(r) for r in rows]
        finally:
            conn.close()

    def get_by_telemetry(self, telemetry: str) -> List[CanonicalRule]:
        conn = self._get_conn()
        try:
            rows = conn.execute("""
                SELECT r.* FROM rules r 
                JOIN rule_log_sources s ON r.id = s.rule_id 
                WHERE s.log_source = ?
            """, (telemetry.lower().strip(),)).fetchall()
            return [self._row_to_rule(r) for r in rows]
        finally:
            conn.close()

    def get_all_rules(self) -> List[CanonicalRule]:
        conn = self._get_conn()
        try:
            rows = conn.execute("SELECT * FROM rules").fetchall()
            return [self._row_to_rule(r) for r in rows]
        finally:
            conn.close()

    def get_bundle(self) -> Optional[DetectionBundle]:
        rules = self.get_all_rules()
        if not rules:
            return None
        conn = self._get_conn()
        try:
            v_row = conn.execute("SELECT value FROM metadata WHERE key = 'version'").fetchone()
            h_row = conn.execute("SELECT value FROM metadata WHERE key = 'bundle_hash'").fetchone()
            version = v_row["value"] if v_row else "1.0.0"
            bundle_hash = h_row["value"] if h_row else ""
        finally:
            conn.close()
            
        return DetectionBundle(
            version=DetectionVersion(version=version, bundle_hash=bundle_hash),
            rules={r.id: r for r in rules}
        )
