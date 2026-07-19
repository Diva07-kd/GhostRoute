"""
Tests for MITRE ATT&CK STIX Metadata Catalog
"""

from ghostroute.schema.attack_catalog import (
    get_technique_metadata,
    get_techniques_by_tactic,
    list_supported_techniques,
)


def test_get_technique_metadata():
    meta = get_technique_metadata("T1021.002")
    assert meta is not None
    assert meta.technique_id == "T1021.002"
    assert meta.name == "Remote Services: SMB/Windows Admin Shares"
    assert meta.tactic == "Lateral Movement"
    assert len(meta.data_sources) > 0
    assert len(meta.mitigations) > 0


def test_list_supported_techniques():
    techs = list_supported_techniques()
    assert len(techs) >= 20
    assert "T1021.001" in techs
    assert "T1003.001" in techs


def test_get_techniques_by_tactic():
    lm_techs = get_techniques_by_tactic("lateral movement")
    assert len(lm_techs) >= 3
    ids = [t.technique_id for t in lm_techs]
    assert "T1021.001" in ids
    assert "T1021.002" in ids
