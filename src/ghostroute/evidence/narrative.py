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
) -> str:
    """
    Generate a deterministic, human-readable narrative explaining the lateral
    movement chain, technique contexts, and ML/signature agreements.

    Parameters
    ----------
    entry_point: Entry node name.
    terminal_point: Terminal node name.
    time_span_seconds: Duration of the path.
    risk_tier: Calculated risk tier.
    hops: List of compiled HopEvidence.

    Returns
    -------
    Deterministic narrative string.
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

        if h.ml_agreement == "agrees":
            tech = h.ml_predicted_technique or "unknown"
            sentence = (
                f"At {ts_str}, event {h.event_id} showed lateral activity from {h.src_entity} "
                f"to {h.dst_entity} (technique {tech}). Signature matches and ML classification "
                f"both agreed on this threat behavior."
            )
        elif h.ml_agreement == "disagrees":
            if h.ml_predicted_technique == "benign" or not h.ml_predicted_technique:
                sentence = (
                    f"At {ts_str}, event {h.event_id} from {h.src_entity} to {h.dst_entity} "
                    f"was flagged by rule(s) [{rules_str}], but the ML classifier disagreed, "
                    f"scoring this event as likely benign."
                )
            else:
                sentence = (
                    f"At {ts_str}, event {h.event_id} from {h.src_entity} to {h.dst_entity} "
                    f"was flagged by rule(s) [{rules_str}], but the ML classifier disagreed, "
                    f"predicting technique {h.ml_predicted_technique} instead."
                )
        elif h.ml_agreement == "rule_only":
            sentence = (
                f"At {ts_str}, event {h.event_id} from {h.src_entity} to {h.dst_entity} "
                f"matched signature rule(s) [{rules_str}]."
            )
        else:  # anomaly_only
            tech = h.ml_predicted_technique or "unknown"
            sentence = (
                f"At {ts_str}, anomalous activity was detected in event {h.event_id} from "
                f"{h.src_entity} to {h.dst_entity}. The ML classifier predicted technique {tech}."
            )

        hop_sentences.append(sentence)

    body_text = " ".join(hop_sentences)

    # 3. Closing justification
    agreed_count = sum(1 for h in hops if h.ml_agreement == "agrees")
    closing_sentence = (
        f"Risk tier justification: Evaluated as {risk_tier} threat severity due to "
        f"{agreed_count} out of {hop_count} hops showing consensus signature and "
        f"machine learning threat correlation."
    )

    return f"{summary_sentence}\n\nTimeline Details:\n{body_text}\n\n{closing_sentence}"
