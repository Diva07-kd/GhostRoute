"""
Tests for Enterprise Dataset Normalization & Integrity
"""

from pathlib import Path

from ghostroute.schema.canonical_event import CanonicalEvent

ENTERPRISE_CANONICAL = Path("datasets/enterprise_samples/canonical.jsonl")


def test_enterprise_samples_file_exists():
    assert ENTERPRISE_CANONICAL.exists()


def test_enterprise_samples_parse_as_canonical_events():
    events = []
    with open(ENTERPRISE_CANONICAL, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                events.append(CanonicalEvent.from_jsonl_line(line))

    assert len(events) == 300
    sources = {e.source_type for e in events}
    assert "atomic_red_team" in sources
    assert "caldera" in sources
    assert "evtx_attack" in sources
    assert "sentinel" in sources
    assert "elastic" in sources
