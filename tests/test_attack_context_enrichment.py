"""
Tests for ATT&CK Context Enrichment logic
"""

from ghostroute.evidence.attack_context import enrich_techniques


def test_enrich_techniques_known_and_unknown():
    # 1. Test known technique (from catalog, e.g. T1047)
    res = enrich_techniques(["T1047", "T9999"])
    assert len(res) == 2

    # T1047 WMI Command Execution
    assert res[0]["technique_id"] == "T1047"
    assert "Windows Management Instrumentation" in res[0]["name"] or res[0]["name"] == "Windows Management Instrumentation"
    assert res[0]["tactic"] == "Execution"

    # Unknown fallback T9999
    assert res[1]["technique_id"] == "T9999"
    assert res[1]["name"] == "unknown"
    assert res[1]["tactic"] == "unknown"
