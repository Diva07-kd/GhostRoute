"""
GhostRoute — Threat Intelligence & IOC Correlation Engine Unit Tests
"""

from __future__ import annotations

import json
from pathlib import Path
import pytest
from typer.testing import CliRunner

from threat_intelligence.threat_db import ThreatKnowledgeBase
from threat_intelligence.providers.threatfox import ThreatFoxProvider
from threat_intelligence.providers.misp import MISPProvider
from threat_intelligence.providers.capec import CAPECProvider
from threat_intelligence.providers.cve import CVEProvider
from threat_intelligence.correlation_engine import ThreatCorrelator
from threat_intelligence.risk_engine import RiskEngine
from threat_intelligence.models import ThreatIndicator, ThreatActor, Campaign, MalwareFamily
from ghostroute.cli import app


def test_threat_knowledge_base(tmp_path: Path):
    db_file = tmp_path / "test_threat.db"
    kb = ThreatKnowledgeBase(db_path=db_file)
    kb.clear()
    
    # Verify save & retrieve indicator
    ind = ThreatIndicator(
        id="indicator--1111",
        ioc_type="IPv4",
        ioc_value="1.2.3.4",
        confidence=90.0,
        risk_score=80.0,
        source_providers=["threatfox"],
        tags=["malicious", "c2"],
        retrieved_time="2026-07-25T05:00:00Z"
    )
    kb.save_indicator(ind)
    
    retrieved = kb.get_indicator("1.2.3.4")
    assert retrieved is not None
    assert retrieved.ioc_value == "1.2.3.4"
    assert retrieved.confidence == 90.0
    
    # Verify save & retrieve vulnerability
    kb.save_vulnerability("CVE-2021-44228", 10.0, 0.97, True, "Log4Shell RCE")
    vuln = kb.get_vulnerability("CVE-2021-44228")
    assert vuln is not None
    assert vuln["cvss"] == 10.0
    assert vuln["epss"] == 0.97
    assert vuln["cisa_kev"] == 1


def test_threat_providers():
    tf = ThreatFoxProvider()
    assert tf.name == "threatfox"
    score = tf.lookup_ip("192.0.2.1")
    assert score is not None
    assert score.score == 100.0
    
    misp = MISPProvider()
    assert misp.name == "misp"
    score_hash = misp.lookup_hash("44d88612fe8383e36dd21d27163c2966")
    assert score_hash is not None
    assert score_hash.score == 95.0
    
    capec = CAPECProvider()
    pattern = capec.lookup_capec("CAPEC-115")
    assert pattern is not None
    assert "Disclosing Memory" in pattern["name"]
    
    cve = CVEProvider()
    vuln = cve.lookup_cve("CVE-2021-44228")
    assert vuln is not None
    assert vuln["cvss"] == 10.0


def test_threat_correlator_and_bundle(tmp_path: Path):
    db_file = tmp_path / "test_threat_correlate.db"
    kb = ThreatKnowledgeBase(db_path=db_file)
    kb.clear()
    
    # Save seed entities
    ind = ThreatIndicator(
        id="indicator--1111",
        ioc_type="IPv4",
        ioc_value="198.51.100.22",
        confidence=90.0,
        risk_score=95.0,
        source_providers=["misp"],
        related_actors=["APT29"],
        related_malware=["Cobalt Strike"],
        retrieved_time="2026-07-25T05:00:00Z"
    )
    kb.save_indicator(ind)
    
    actor = ThreatActor(id="threat-actor--1", name="APT29", aliases=["Cozy Bear"])
    kb.save_actor(actor)
    
    malware = MalwareFamily(id="malware--1", name="Cobalt Strike", aliases=["Beacon"])
    kb.save_malware(malware)
    
    kb.save_vulnerability("CVE-2020-1472", 10.0, 0.85, True, "ZeroLogon RCE")
    
    # Correlate
    correlator = ThreatCorrelator(kb)
    bundle = correlator.correlate_event(["198.51.100.22", "CVE-2020-1472"])
    
    assert bundle.overall_risk == "Critical"
    assert bundle.risk_score > 90.0
    assert len(bundle.actors) == 1
    assert bundle.actors[0].name == "APT29"
    assert len(bundle.malware) == 1
    assert bundle.malware[0].name == "Cobalt Strike"
    assert len(bundle.cves) == 1
    assert bundle.cves[0]["cve_id"] == "CVE-2020-1472"


def test_composite_risk_scoring():
    risk_eng = RiskEngine()
    
    # Max risk inputs
    score = risk_eng.calculate_composite_risk(
        reputations=[],
        detection_confidence=100.0,
        cvss=10.0,
        epss=1.0,
        cisa_kev=True,
        has_actors=True,
        has_malware=True
    )
    # 0.4*0 + 0.2*100 + 10.0*2.0 + 1.0*10.0 + 15.0 + 10.0 + 10.0 = 20 + 20 + 10 + 15 + 10 + 10 = 85.0
    assert score == 85.0
    
    # With a high reputation score
    from threat_intelligence.models import ReputationScore
    reps = [ReputationScore(provider="virustotal", score=100.0, confidence=100.0)]
    score_rep = risk_eng.calculate_composite_risk(
        reputations=reps,
        detection_confidence=100.0,
        cvss=10.0,
        epss=1.0,
        cisa_kev=True,
        has_actors=True,
        has_malware=True
    )
    # base_reputation = 100.0
    # 0.4*100 + 0.2*100 + 10*2 + 1*10 + 15 + 10 + 10 = 40 + 20 + 20 + 10 + 15 + 10 + 10 = 125.0 (capped at 100)
    assert score_rep == 100.0
    assert risk_eng.map_to_tier(score_rep) == "Critical"


def test_cli_threat_commands():
    runner = CliRunner()
    
    # Test update command
    res = runner.invoke(app, ["threat", "update"])
    assert res.exit_code == 0
    assert "Success" in res.stdout

    # Test stats command
    res = runner.invoke(app, ["threat", "stats"])
    assert res.exit_code == 0
    assert "Database Summary" in res.stdout

    # Test search command
    res = runner.invoke(app, ["threat", "search", "APT29"])
    assert res.exit_code == 0
    assert "Matches" in res.stdout

    # Test lookup command
    res = runner.invoke(app, ["threat", "lookup", "192.0.2.1"])
    assert res.exit_code == 0
    assert "Composite Score" in res.stdout

    # Test providers command
    res = runner.invoke(app, ["threat", "providers"])
    assert res.exit_code == 0
    assert "Providers" in res.stdout

    # Test verify command
    res = runner.invoke(app, ["threat", "verify"])
    assert res.exit_code == 0
    assert "Integrity verified" in res.stdout
