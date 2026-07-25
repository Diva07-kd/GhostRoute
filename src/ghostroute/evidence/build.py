"""
GhostRoute — Evidence Packet Builder
=====================================
Orchestrates compiling, enriching, and assembling EvidencePackets from
reconstructed AttackPaths and original DetectionResult logs.
"""

from __future__ import annotations

from pathlib import Path

from typing import Literal

from ghostroute.evidence.attack_context import enrich_techniques
from ghostroute.evidence.narrative import generate_narrative
from ghostroute.evidence.risk_scoring import calculate_risk_score
from ghostroute.evidence.schema import EvidencePacket, HopEvidence, ObservedEvent, DetectionEvidence
from ghostroute.evidence.shap_rejoin import (
    load_detection_results_by_event_id,
    lookup_shap_features,
)
from ghostroute.reconstruction.schema import AttackPath


def build_evidence_packets(
    attack_paths_path: Path,
    detections_path: Path,
) -> tuple[list[EvidencePacket], int]:
    """
    Compile AttackPaths and rejoin with DetectionResults to build EvidencePackets.

    Parameters
    ----------
    attack_paths_path: Path to the attack paths JSONL file.
    detections_path: Path to the detections JSONL file.

    Returns
    -------
    Tuple containing the compiled list of EvidencePackets, and the count of hops
    where SHAP re-join failed due to missing event_id keys in detections.
    """
    detections_map = load_detection_results_by_event_id(detections_path)
    packets: list[EvidencePacket] = []
    shap_failed_count = 0

    if not attack_paths_path.exists():
        return packets, shap_failed_count

    with open(attack_paths_path, encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue

            path = AttackPath.model_validate_json(line)
            hops_evidence: list[HopEvidence] = []

            for hop in path.hops:
                event_id = hop.event_id
                det = detections_map.get(event_id)

                # Re-join SHAP features (graceful degradation)
                shap_features = lookup_shap_features(detections_map, event_id)
                if event_id not in detections_map:
                    shap_failed_count += 1

                # Extrapolate detection context
                rule_match_ids = hop.rule_match_ids
                rule_derived_technique = None
                campaign_link_probability = hop.campaign_link_probability
                transition_confidence = hop.transition_confidence

                if det is not None:
                    rule_match_ids = [rm.rule_id for rm in det.rule_matches]
                    rule_derived_technique = next(
                        (rm.attack_technique for rm in det.rule_matches if rm.attack_technique),
                        None,
                    )
                    if det.campaign_link_probability is not None:
                        campaign_link_probability = det.campaign_link_probability

                # Classify ML/signature agreement based on CCM
                has_rule = bool(rule_match_ids)
                has_ccm = campaign_link_probability is not None and campaign_link_probability >= 0.50

                ml_agreement: Literal["agrees", "disagrees", "rule_only", "anomaly_only", "ml_only"]
                if has_rule and has_ccm:
                    ml_agreement = "agrees"
                elif has_rule and campaign_link_probability is not None and campaign_link_probability < 0.50:
                    ml_agreement = "disagrees"
                elif has_rule:
                    ml_agreement = "rule_only"
                elif has_ccm:
                    ml_agreement = "ml_only"
                else:
                    ml_agreement = "anomaly_only"

                # Sub-model creation for graph-first conceptual evidence separation
                observed_event = ObservedEvent(
                    event_id=event_id,
                    src_entity=hop.src_entity,
                    dst_entity=hop.dst_entity,
                    timestamp=hop.timestamp,
                    event_type=hop.event_type,
                )

                confidence_score = getattr(det, "confidence_score", None) if det is not None else None
                detection_evidence = DetectionEvidence(
                    rule_match_ids=rule_match_ids,
                    rule_derived_technique=rule_derived_technique,
                    campaign_link_probability=campaign_link_probability,
                    transition_confidence=transition_confidence,
                    anomaly_score=hop.anomaly_score,
                    confidence_score=confidence_score,
                    ml_agreement=ml_agreement,
                    shap_top_features=shap_features,
                )

                hop_ev = HopEvidence(
                    event_id=event_id,
                    src_entity=hop.src_entity,
                    dst_entity=hop.dst_entity,
                    timestamp=hop.timestamp,
                    rule_match_ids=rule_match_ids,
                    rule_derived_technique=rule_derived_technique,
                    campaign_link_probability=campaign_link_probability,
                    transition_confidence=transition_confidence,
                    ml_agreement=ml_agreement,
                    shap_top_features=shap_features,
                    anomaly_score=hop.anomaly_score,
                    observed_event=observed_event,
                    detection_evidence=detection_evidence,
                )
                hops_evidence.append(hop_ev)

            # Enforce chronological ordering of hops
            hops_evidence.sort(key=lambda h: h.timestamp)

            # Compute timeline stats
            time_span_seconds = (
                hops_evidence[-1].timestamp - hops_evidence[0].timestamp
            ).total_seconds()

            # Compile observed techniques from rule derived techniques
            observed_tids = []
            # Also add rule derived techniques if missing
            for h in hops_evidence:
                if h.rule_derived_technique:
                    observed_tids.append(h.rule_derived_technique)
            observed_tids = list(set(observed_tids))

            attack_techniques_observed = enrich_techniques(observed_tids)

            # Score risk
            risk_score, risk_tier = calculate_risk_score(hops_evidence)

            # Generate deterministic narrative (Constraint 3)
            narrative = generate_narrative(
                entry_point=path.entry_point,
                terminal_point=path.terminal_point,
                time_span_seconds=time_span_seconds,
                risk_tier=risk_tier,
                hops=hops_evidence,
            )

            packet = EvidencePacket(
                path_id=path.path_id,
                hops=hops_evidence,
                attack_techniques_observed=attack_techniques_observed,
                risk_score=risk_score,
                risk_tier=risk_tier,
                narrative=narrative,
                entry_point=path.entry_point,
                terminal_point=path.terminal_point,
                time_span_seconds=time_span_seconds,
                route_rank=getattr(path, "route_rank", None),
                business_impact=getattr(path, "business_impact", None),
                reason_for_ranking=getattr(path, "reason_for_ranking", None),
            )
            packets.append(packet)

    return packets, shap_failed_count
