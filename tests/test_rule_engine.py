"""
Unit tests for the Sigma-subset Rule Engine.
"""

from __future__ import annotations

from datetime import UTC
from pathlib import Path

import yaml

from ghostroute.detection.rules.rule_engine import RuleEngine
from ghostroute.schema.canonical_event import CanonicalEvent, EventType


def create_rule_file(path: Path, content: dict) -> None:
    with open(path, "w", encoding="utf-8") as f:
        yaml.dump(content, f)


def make_event(
    process_name: str | None = None,
    command_line: str | None = None,
    event_type: EventType = EventType.process_create,
) -> CanonicalEvent:
    from datetime import datetime

    return CanonicalEvent(
        timestamp=datetime.fromtimestamp(1000, tz=UTC),
        source_type="lanl",
        src_entity="U6",
        event_type=event_type,
        process_name=process_name,
        command_line=command_line,
    )


class TestRuleEngine:
    def test_exact_and_modifier_matching(self, tmp_path: Path) -> None:
        """Verify that basic modifiers (|contains, |startswith, |endswith) match correctly."""
        rule_dir = tmp_path / "rules"
        rule_dir.mkdir()

        rule1_content = {
            "title": "PsExec Service Execution",
            "id": "rule-1",
            "detection": {
                "selection": {
                    "process_name|endswith": "psexesvc.exe",
                    "command_line|contains": "admin$",
                },
                "condition": "selection",
            },
            "tags": ["attack.t1021.002"],
        }
        create_rule_file(rule_dir / "rule1.yml", rule1_content)

        engine = RuleEngine()
        engine.load_rules(rule_dir)
        assert len(engine.rules) == 1

        # Match case
        ev_match = make_event(
            process_name="C:\\Windows\\psexesvc.exe",
            command_line="psexesvc.exe admin$ /accepteula",
        )
        matches = engine.evaluate(ev_match)
        assert len(matches) == 1
        assert matches[0].rule_id == "rule-1"
        assert matches[0].attack_technique == "T1021.002"

        # Non-match case: missing command_line condition
        ev_no_match = make_event(
            process_name="C:\\Windows\\psexesvc.exe",
            command_line="psexesvc.exe /accepteula",
        )
        assert len(engine.evaluate(ev_no_match)) == 0

    def test_condition_logical_evaluation(self, tmp_path: Path) -> None:
        """Verify logic combinations (and/or) between two rule selections."""
        rule_dir = tmp_path / "rules"
        rule_dir.mkdir()

        rule_content = {
            "title": "Suspicious Process",
            "id": "rule-2",
            "detection": {
                "sel_cmd": {"process_name": "cmd.exe"},
                "sel_powershell": {"process_name": "powershell.exe"},
                "condition": "sel_cmd or sel_powershell",
            },
        }
        create_rule_file(rule_dir / "rule2.yml", rule_content)

        engine = RuleEngine()
        engine.load_rules(rule_dir)

        # Match cmd.exe
        assert len(engine.evaluate(make_event(process_name="cmd.exe"))) == 1
        # Match powershell.exe
        assert len(engine.evaluate(make_event(process_name="powershell.exe"))) == 1
        # No match other process
        assert len(engine.evaluate(make_event(process_name="notepad.exe"))) == 0

    def test_modifier_startswith(self, tmp_path: Path) -> None:
        rule_dir = tmp_path / "rules"
        rule_dir.mkdir()

        rule_content = {
            "title": "Powershell Prefix",
            "id": "rule-3",
            "detection": {
                "selection": {"command_line|startswith": "powershell -enc"},
                "condition": "selection",
            },
        }
        create_rule_file(rule_dir / "rule3.yml", rule_content)

        engine = RuleEngine()
        engine.load_rules(rule_dir)

        assert len(engine.evaluate(make_event(command_line="powershell -enc AAAAA"))) == 1
        assert len(engine.evaluate(make_event(command_line="run powershell -enc AAAAA"))) == 0
