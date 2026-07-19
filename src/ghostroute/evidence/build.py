"""
GhostRoute — Evidence Packet Builder
=====================================
Orchestrates compiling, enriching, and assembling EvidencePackets from
reconstructed AttackPaths and original DetectionResult logs.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ghostroute.evidence.attack_context import enrich_techniques
from ghostroute.evidence.narrative import generate_narrative
from ghostroute.evidence.risk_scoring import calculate_risk_score
from ghostroute.evidence.schema import EvidencePacket, HopEvidence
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
                ml_predicted_technique = hop.predicted_technique

                if det is not None:
                    rule_match_ids = [rm.rule_id for rm in det.rule_matches]
                    rule_derived_technique = next(
                        (rm.attack_technique for rm in det.rule_matches if rm.attack_technique),
                        None,
                    )
                    if det.technique_prediction:
                        ml_predicted_technique = det.technique_prediction.predicted_class

                # Classify ML/signature agreement (Constraint 2)
                if rule_match_ids:
                    if (
                        ml_predicted_technique == "benign"
                        or ml_predicted_technique is None
                    ):
                        ml_agreement = "disagrees"
                    else:
                        if rule_derived_technique is not None:
                            if rule_derived_technique.upper() == ml_predicted_technique.upper():
                                ml_agreement = "agrees"
                            else:
                                ml_agreement = "disagrees"
                        else:
                            ml_agreement = "rule_only"
                else:
                    ml_agreement = "anomaly_only"

                hop_ev = HopEvidence(
                    event_id=event_id,
                    src_entity=hop.src_entity,
                    dst_entity=hop.dst_entity,
                    timestamp=hop.timestamp,
                    rule_match_ids=rule_match_ids,
                    rule_derived_technique=rule_derived_technique,
                    ml_predicted_technique=ml_predicted_technique,
                    ml_agreement=ml_agreement,
                    shap_top_features=shap_features,
                    anomaly_score=hop.anomaly_score,
                )
                hops_evidence.append(hop_ev)

            # Enforce chronological ordering of hops
            hops_evidence.sort(key=lambda h: h.timestamp)

            # Compute timeline stats
            time_span_seconds = (
                hops_evidence[-1].timestamp - hops_evidence[0].timestamp
            ).total_seconds()

            # Compile observed techniques
            observed_tids = list(
                {
                    h.ml_predicted_technique
                    for h in hops_evidence
                    if h.ml_predicted_technique and h.ml_predicted_technique != "benign"
                }
            )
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
            )
            packets.append(packet)

    return packets, shap_failed_count
