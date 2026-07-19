"""
Tests for Expanded Enterprise Sigma Rules (Rules 26 to 35)
"""

from pathlib import Path

from ghostroute.detection.rules.rule_engine import RuleEngine
from ghostroute.detection.rules.sigma_loader import load_sigma_rule
from ghostroute.schema.canonical_event import CanonicalEvent, EventType

RULES_DIR = Path("rules/sigma")


def test_rule_count_is_35():
    rules = [load_sigma_rule(p) for p in sorted(RULES_DIR.glob("*.yml"))]
    assert len(rules) == 35


def test_enterprise_rules_sources_present():
    engine = RuleEngine()
    engine.load_rules(RULES_DIR)

    sources = {r.extra.get("source") for r in engine.rules if r.extra}
    assert "Microsoft Sentinel Analytics Rules" in sources
    assert "Elastic Detection Rules" in sources
    assert "Splunk Security Content" in sources
    assert "Atomic Red Team" in sources
    assert "SigmaHQ Rules" in sources


def test_rule_26_impossible_travel_evaluates():
    engine = RuleEngine()
    engine.load_rules(RULES_DIR)

    evt = CanonicalEvent(
        event_id="e-26",
        timestamp="2026-07-19T10:00:00Z",
        source_type="sentinel",
        src_entity="user@domain.com",
        dst_entity="HOST1",
        event_type=EventType.logon,
        command_line="impossible_travel login from IP 1.2.3.4 and 5.6.7.8",
    )

    matches = engine.evaluate(evt)
    rule_ids = [m.rule_id for m in matches]
    assert "26000000-0001-4000-8000-000000000026" in rule_ids
