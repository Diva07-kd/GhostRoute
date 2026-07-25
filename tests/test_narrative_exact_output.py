"""
Tests for Exact Narrative Template Output matching (Constraint 3)
"""

from datetime import UTC, datetime

from ghostroute.evidence.narrative import generate_narrative
from ghostroute.evidence.schema import HopEvidence


def test_exact_narrative_matching():
    h1 = HopEvidence(
        event_id="evt-1234",
        src_entity="attacker",
        dst_entity="victim",
        timestamp=datetime(2026, 7, 19, 10, 0, 0, tzinfo=UTC),
        rule_match_ids=["rule-xyz"],
        ml_agreement="disagrees",
        campaign_link_probability=0.15,
    )

    narrative = generate_narrative(
        entry_point="attacker",
        terminal_point="victim",
        time_span_seconds=120.5,
        risk_tier="critical",
        hops=[h1],
        include_pecm=False,
    )

    expected = (
        "Lateral movement chain consisting of 1 hops detected spanning from "
        "entry point 'attacker' to terminal point 'victim' over a "
        "duration of 120.5 seconds. The path was evaluated as critical risk.\n\n"
        "Timeline Details:\n"
        "At 2026-07-19 10:00:00, event evt-1234 from attacker to victim "
        "was flagged by rule(s) [rule-xyz], but the CCM transition model disagreed, "
        "scoring campaign link continuity low (probability: 0.15).\n\n"
        "Risk tier justification: Evaluated as critical threat severity due to "
        "0 out of 1 hops showing consensus signature and "
        "machine learning campaign link correlation."
    )

    # Strict string equality assertion
    assert narrative == expected
