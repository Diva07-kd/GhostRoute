"""
GhostRoute — Confidence Explainer
=================================
Formats human-readable explainability breakdowns, SHAP-style feature importances, and narratives.
"""

from __future__ import annotations

from typing import Any


class ConfidenceExplainer:
    """
    Exposes explainability diagnostics for PECM confidence results.
    """

    @staticmethod
    def generate_breakdown(
        evidence_score: float,
        correlation_score: float,
        graph_score: float,
        timeline_score: float,
        continuity_score: float,
        uncertainty_penalty: float,
    ) -> dict[str, float]:
        """
        Computes SHAP-style contributions for the final route confidence score.
        """
        # Baseline start score
        shap = {
            "baseline_prior": 0.05,
            "evidence_boost": float(evidence_score * 0.25),
            "correlation_boost": float(correlation_score * 0.20),
            "graph_structural_boost": float(graph_score * 0.15),
            "timeline_consistency_boost": float(timeline_score * 0.15),
            "campaign_continuity_boost": float(continuity_score * 0.25),
            "uncertainty_attenuation": float(-uncertainty_penalty),
        }
        return shap

    @staticmethod
    def generate_narrative(
        final_score: float,
        breakdown: dict[str, float],
        missing_critical_sources: list[str],
    ) -> str:
        narrative = f"Reconstructed route evaluated with {final_score * 100:.1f}% confidence. "
        
        # Identify dominant contributors
        boosts = {k: v for k, v in breakdown.items() if k != "baseline_prior" and v > 0.0}
        if boosts:
            dominant = max(boosts, key=boosts.get)
            dom_name = dominant.replace("_boost", "").replace("_", " ")
            narrative += f"The highest confidence booster was {dom_name} (+{boosts[dominant]*100:.1f}%). "

        if missing_critical_sources:
            narrative += f"Uncertainty penalty applied due to missing telemetry from: {', '.join(missing_critical_sources)}. "
        else:
            narrative += "All expected logging domains were active and consistent, showing strong confirmation."

        return narrative
