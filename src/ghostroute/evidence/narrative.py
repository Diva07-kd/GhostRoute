"""
GhostRoute — Deterministic Narrative Timeline Generator
========================================================
Generates human-readable timeline narratives for reconstructed lateral movement paths
using strict string templates, fulfilling Constraint 2 and Constraint 3.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ghostroute.evidence.schema import HopEvidence


def generate_narrative(
    entry_point: str,
    terminal_point: str,
    time_span_seconds: float,
    risk_tier: str,
    hops: list[HopEvidence],
    include_pecm: bool = True,
) -> str:
    """
    Generate a deterministic, human-readable narrative explaining the lateral
    movement chain, campaign continuity, and ML/signature agreements.
    """
    hop_count = len(hops)

    # 1. Opening summary
    summary_sentence = (
        f"Lateral movement chain consisting of {hop_count} hops detected spanning from "
        f"entry point '{entry_point}' to terminal point '{terminal_point}' over a "
        f"duration of {time_span_seconds:.1f} seconds. The path was evaluated as {risk_tier} risk."
    )

    # 2. Hop by hop description
    hop_sentences: list[str] = []
    for h in hops:
        ts_str = h.timestamp.strftime("%Y-%m-%d %H:%M:%S")
        rules_str = ", ".join(h.rule_match_ids)
        prob = h.campaign_link_probability if h.campaign_link_probability is not None else 0.0

        if h.ml_agreement == "agrees":
            sentence = (
                f"At {ts_str}, event {h.event_id} showed lateral activity from {h.src_entity} "
                f"to {h.dst_entity}. Signature matches and CCM transition classification "
                f"both agreed on this threat campaign continuity (link probability: {prob:.2f})."
            )
        elif h.ml_agreement == "disagrees":
            sentence = (
                f"At {ts_str}, event {h.event_id} from {h.src_entity} to {h.dst_entity} "
                f"was flagged by rule(s) [{rules_str}], but the CCM transition model disagreed, "
                f"scoring campaign link continuity low (probability: {prob:.2f})."
            )
        elif h.ml_agreement == "rule_only":
            sentence = (
                f"At {ts_str}, event {h.event_id} from {h.src_entity} to {h.dst_entity} "
                f"matched signature rule(s) [{rules_str}]."
            )
        elif h.ml_agreement == "ml_only":
            sentence = (
                f"At {ts_str}, event {h.event_id} from {h.src_entity} to {h.dst_entity} "
                f"showed strong campaign link continuity (probability: {prob:.2f}) according to CCM."
            )
        else:  # anomaly_only
            a_score = h.anomaly_score if h.anomaly_score is not None else 0.0
            sentence = (
                f"At {ts_str}, anomalous activity was detected in event {h.event_id} from "
                f"{h.src_entity} to {h.dst_entity} (anomaly score: {a_score:.2f})."
            )

        hop_sentences.append(sentence)

    body_text = " ".join(hop_sentences)

    # 3. Closing justification
    agreed_count = sum(1 for h in hops if h.ml_agreement == "agrees")
    closing_sentence = (
        f"Risk tier justification: Evaluated as {risk_tier} threat severity due to "
        f"{agreed_count} out of {hop_count} hops showing consensus signature and "
        f"machine learning campaign link correlation."
    )

    # 4. Integrate PECM route confidence breakdown
    pecm_section = ""
    if include_pecm:
        try:
            from ghostroute.reconstruction.schema import PathHop
            from ghostroute.confidence.evidence_model import EvidenceItem
            from ghostroute.confidence.confidence_model import ProbabilisticEvidenceConfidenceModel

            path_hops = []
            evidence_items = []
            for h in hops:
                ph = PathHop(
                    event_id=h.event_id,
                    src_entity=h.src_entity,
                    dst_entity=h.dst_entity or "",
                    timestamp=h.timestamp,
                    event_type="logon" if "logon" in str(h.rule_match_ids) else "other",
                    rule_match_ids=h.rule_match_ids,
                    anomaly_score=h.anomaly_score,
                    campaign_link_probability=h.campaign_link_probability,
                    transition_confidence=0.80,
                )
                path_hops.append(ph)

                for rule in h.rule_match_ids:
                    evidence_items.append(
                        EvidenceItem.build(
                            evidence_id=rule,
                            evidence_type=ph.event_type,
                            evidence_source="sigma",
                            timestamp=h.timestamp,
                            affected_entity=h.src_entity,
                            confidence=1.0,
                            explainability=f"Sigma match: {rule}",
                        )
                    )

            pecm_res = ProbabilisticEvidenceConfidenceModel.evaluate_route_confidence(path_hops, evidence_items)
            pecm_section = (
                f"\n\nPECM Probabilistic Route Confidence: {pecm_res['route_confidence']*100:.1f}%\n"
                f"PECM Narrative: {pecm_res['narrative']}"
            )
        except Exception as ex:
            pecm_section = f"\n\nPECM Evaluation Error: {ex}"

    return f"{summary_sentence}\n\nTimeline Details:\n{body_text}\n\n{closing_sentence}{pecm_section}"
