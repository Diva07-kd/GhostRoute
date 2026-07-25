"""
GhostRoute — Probabilistic Evidence Confidence Model (PECM)
=============================================================
The central PECM mathematical engine combining evidence, graph connectivity, temporal alignment,
and CCM probabilities to output calibrated route confidence.
"""

from __future__ import annotations

import math
from typing import TYPE_CHECKING
from ghostroute.confidence.evidence_quality import EvidenceQualityEvaluator
from ghostroute.confidence.calibration import ConfidenceCalibrator
from ghostroute.confidence.uncertainty import UncertaintyEstimator
from ghostroute.confidence.confidence_explainer import ConfidenceExplainer

if TYPE_CHECKING:
    import networkx as nx
    from ghostroute.reconstruction.schema import PathHop
    from ghostroute.confidence.evidence_model import EvidenceItem


class ProbabilisticEvidenceConfidenceModel:
    """
    PECM core logic. Computes P(Route is Correct | Evidence) for reconstructed attack routes.
    """

    @staticmethod
    def evaluate_route_confidence(
        hops: list[PathHop],
        evidence_items: list[EvidenceItem],
        graph: nx.MultiDiGraph | None = None,
        campaign_continuity_score: float | None = None,
        missing_sysmon: bool = False,
        missing_firewall: bool = False,
        missing_ad: bool = False,
    ) -> dict[str, Any]:
        # 1. Evidence Confidence (C_ev)
        if evidence_items:
            num = sum(item.weight * item.confidence * item.evidence_reliability for item in evidence_items)
            denom = sum(item.weight for item in evidence_items)
            c_ev = num / denom if denom > 0 else 0.5
        else:
            c_ev = 0.5

        # 2. Correlation Confidence (C_corr)
        # Average transition confidence of the path hops
        c_corr = sum(h.transition_confidence if h.transition_confidence is not None else 0.50 for h in hops) / len(hops) if hops else 0.5

        # 3. Graph Confidence (C_graph)
        c_graph = 1.0
        # Check connectivity and loops
        seen = set()
        has_loop = False
        has_disconnect = False
        for i, h in enumerate(hops):
            # Check loops
            if h.src_entity in seen or (h.dst_entity and h.dst_entity in seen):
                has_loop = True
            seen.add(h.src_entity)
            if h.dst_entity:
                seen.add(h.dst_entity)

            # Check disconnection (not contiguous)
            if i > 0 and hops[i - 1].dst_entity != h.src_entity:
                has_disconnect = True

        if has_loop:
            c_graph -= 0.20
        if has_disconnect:
            c_graph -= 0.30
        c_graph = max(c_graph, 0.10)

        # 4. Timeline Confidence (C_time)
        if len(hops) < 2:
            c_time = 1.0
        else:
            gaps = []
            for i in range(len(hops) - 1):
                gap = abs((hops[i+1].timestamp - hops[i].timestamp).total_seconds())
                gaps.append(gap)
            avg_gap = sum(gaps) / len(gaps)
            c_time = float(math.exp(-avg_gap / 14400.0))

        # 5. Campaign Continuity Confidence (C_ccm)
        if campaign_continuity_score is not None:
            c_ccm = campaign_continuity_score
        else:
            continuity_sum = sum(h.campaign_link_probability if h.campaign_link_probability is not None else 0.5 for h in hops) / len(hops) if hops else 0.5
            c_ccm = continuity_sum

        # Aggregate components (weighted ensemble)
        raw_score = (
            0.25 * c_ev +
            0.20 * c_corr +
            0.15 * c_graph +
            0.15 * c_time +
            0.25 * c_ccm
        )

        # Apply Uncertainty multiplier
        conflict_ratio = 1.0 - EvidenceQualityEvaluator.calculate_consistency(evidence_items)
        uncertainty_mult = UncertaintyEstimator.calculate_uncertainty_multiplier(
            evidence_items,
            has_missing_sysmon=missing_sysmon,
            has_missing_firewall=missing_firewall,
            has_missing_ad=missing_ad,
            conflict_ratio=conflict_ratio,
        )
        score_attenuated = raw_score * uncertainty_mult

        # Apply calibration (Platt Scaling to bound mathematically between 0.0 and 1.0)
        calibrated_score = ConfidenceCalibrator.platt_scaling(score_attenuated)

        # Explainer SHAP-style breakdown
        breakdown = ConfidenceExplainer.generate_breakdown(
            evidence_score=c_ev,
            correlation_score=c_corr,
            graph_score=c_graph,
            timeline_score=c_time,
            continuity_score=c_ccm,
            uncertainty_penalty=1.0 - uncertainty_mult,
        )

        missing_critical = []
        if missing_sysmon:
            missing_critical.append("Sysmon")
        if missing_firewall:
            missing_critical.append("Firewall")
        if missing_ad:
            missing_critical.append("Active Directory")

        narrative = ConfidenceExplainer.generate_narrative(
            final_score=calibrated_score,
            breakdown=breakdown,
            missing_critical_sources=missing_critical,
        )

        return {
            "route_confidence": calibrated_score,
            "components": {
                "evidence_confidence": c_ev,
                "correlation_confidence": c_corr,
                "graph_confidence": c_graph,
                "timeline_confidence": c_time,
                "campaign_continuity_confidence": c_ccm,
            },
            "breakdown": breakdown,
            "narrative": narrative,
        }
