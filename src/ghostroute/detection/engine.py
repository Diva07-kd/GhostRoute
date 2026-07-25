"""
GhostRoute — Detection Engine Orchestrator (v2)
================================================
Orchestrates the full multi-stage detection pipeline:

  Stage 1: Sigma Rule matching
  Stage 2a: AutoEncoder anomaly scoring
  Stage 2b: Isolation Forest anomaly scoring
  Stage 3: Threat Intelligence IOC lookup
  Stage 4: UEBA behavioral deviation scoring
  Stage 5: TabTransformer sequence encoding
  Stage 6: LightGBM technique classification (gated on prior stage signals)
  Stage 7: Confidence Engine (weighted fusion of all signals)

Produces a unified DetectionResult per event with:
  - confidence_score (0.0–1.0)
  - alert_level (HIGH / MEDIUM / SUPPRESSED)
  - severity and kill_chain_stage predictions
  - all contributing signal scores
  - SHAP feature explanations (when LightGBM fires)
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterator
from typing import TYPE_CHECKING

import structlog

from ghostroute.detection.anomaly.isolation_forest_model import score_events as if_score_events
from ghostroute.detection.classifier.lightgbm_model import predict_with_shap
from ghostroute.detection.confidence_engine import ConfidenceEngine
from ghostroute.detection.schema import AnomalyScore, DetectionResult

if TYPE_CHECKING:
    import lightgbm as lgb
    from sklearn.ensemble import IsolationForest

    from ghostroute.detection.anomaly.autoencoder_model import AutoEncoderAnomalyModel
    from ghostroute.detection.rules.rule_engine import RuleEngine
    from ghostroute.detection.threat_intel.ioc_lookup import ThreatIntelLookup
    from ghostroute.detection.ueba.ueba_scorer import UebaScorer
    from ghostroute.features.feature_schema import FeatureVector
    from ghostroute.schema.canonical_event import CanonicalEvent

log = structlog.get_logger(__name__)


class DetectionEngine:
    """
    Multi-stage detection engine.

    Parameters
    ----------
    rule_engine: Sigma rule engine
    isolation_forest_models: dict source_type → fitted IsolationForest
    autoencoder_model: fitted AutoEncoderAnomalyModel (optional, recommended)
    lightgbm_model: fitted LightGBM classifier (optional)
    threat_intel: ThreatIntelLookup instance (optional)
    ueba_scorer: UebaScorer instance (optional)
    confidence_engine: ConfidenceEngine instance (uses defaults if None)
    if_threshold: override Isolation Forest anomaly threshold
    """

    def __init__(
        self,
        rule_engine: RuleEngine,
        isolation_forest_models: dict[str, IsolationForest],
        autoencoder_model: AutoEncoderAnomalyModel | None = None,
        lightgbm_model: lgb.LGBMClassifier | None = None,
        threat_intel: ThreatIntelLookup | None = None,
        ueba_scorer: UebaScorer | None = None,
        confidence_engine: ConfidenceEngine | None = None,
    ) -> None:
        self.rule_engine = rule_engine
        self.isolation_forest_models = isolation_forest_models
        self.autoencoder_model = autoencoder_model
        self.lightgbm_model = lightgbm_model
        self.threat_intel = threat_intel
        self.ueba_scorer = ueba_scorer
        self.confidence_engine = confidence_engine or ConfidenceEngine()

        # Entity sliding window for TabTransformer (last 8 FVs per entity)
        self._entity_windows: dict[str, list] = defaultdict(list)

    def run(
        self,
        canonical_events: list[CanonicalEvent],
        feature_vectors: list[FeatureVector],
        if_threshold: float | None = None,
    ) -> Iterator[DetectionResult]:
        """
        Process events through all detection stages.

        Yields DetectionResult per event (only flagged events unless
        SUPPRESS mode is disabled).
        """
        fv_map = {fv.event_id: fv for fv in feature_vectors}

        log.info(
            "detection_run_start",
            events_count=len(canonical_events),
            features_count=len(feature_vectors),
            stages=[
                "sigma", "autoencoder", "isolation_forest",
                "threat_intel", "ueba", "lightgbm", "confidence_engine",
            ],
        )

        for event in canonical_events:
            fv = fv_map.get(event.event_id)
            if not fv:
                log.warning("missing_feature_vector_for_event", event_id=event.event_id)
                continue

            # Update entity window with this event's FV
            entity_key = event.src_entity or "unknown"
            self._entity_windows[entity_key].append(fv)
            if len(self._entity_windows[entity_key]) > 8:
                self._entity_windows[entity_key].pop(0)

            # prev_fv is the one right before the current fv in the window
            prev_fv = self._entity_windows[entity_key][-2] if len(self._entity_windows[entity_key]) >= 2 else None

            result = self._run_event(event, fv, if_threshold, prev_fv)
            yield result

    def _run_event(
        self,
        event: CanonicalEvent,
        fv: FeatureVector,
        if_threshold: float | None,
        prev_fv: FeatureVector | None = None,
    ) -> DetectionResult:
        """Run all detection stages for a single event."""

        # ----------------------------------------------------------------
        # Stage 1: Sigma Rule matching
        # ----------------------------------------------------------------
        rule_matches = self.rule_engine.evaluate(event)
        sigma_score = self.confidence_engine.compute_from_sigma_count(len(rule_matches))
        rule_techniques = [m.attack_technique for m in rule_matches if m.attack_technique]

        # ----------------------------------------------------------------
        # Stage 2a: AutoEncoder anomaly scoring
        # ----------------------------------------------------------------
        ae_raw_score = 0.0
        ae_is_anomalous = False
        ae_normalized = 0.0

        if self.autoencoder_model is not None and getattr(self.autoencoder_model, "_is_fitted", False):
            try:
                ae_result = self.autoencoder_model.score_single(fv)
                ae_raw_score = ae_result.raw_score
                ae_is_anomalous = ae_result.is_anomalous
                # Normalize: clip at 2× threshold → [0, 1]
                threshold = self.autoencoder_model._threshold or 1.0
                ae_normalized = min(ae_raw_score / (2.0 * threshold), 1.0)
            except Exception as exc:
                log.error("autoencoder_scoring_failed", event_id=event.event_id, error=str(exc))

        # ----------------------------------------------------------------
        # Stage 2b: Isolation Forest scoring
        # ----------------------------------------------------------------
        if_model = self.isolation_forest_models.get(event.source_type)
        anomaly_score_obj = AnomalyScore(
            event_id=event.event_id, raw_score=0.0, is_anomalous=False
        )
        if_normalized = 0.0

        if if_model is not None:
            try:
                scores = if_score_events(if_model, [fv], threshold=if_threshold)
                anomaly_score_obj = scores[0]
                if_normalized = ConfidenceEngine.normalize_if_score(anomaly_score_obj.raw_score)
            except Exception as exc:
                log.error("if_scoring_failed", event_id=event.event_id, error=str(exc))
        else:
            log.debug(
                "no_if_model_for_source",
                source_type=event.source_type,
                event_id=event.event_id,
            )

        # ----------------------------------------------------------------
        # Stage 3: Threat Intelligence
        # ----------------------------------------------------------------
        ti_score = 0.0
        if self.threat_intel is not None:
            try:
                ti_result = self.threat_intel.score_event(event)
                ti_score = ti_result.score
            except Exception as exc:
                log.error("threat_intel_failed", event_id=event.event_id, error=str(exc))

        # ----------------------------------------------------------------
        # Stage 4: UEBA
        # ----------------------------------------------------------------
        ueba_score_val = 0.0
        if self.ueba_scorer is not None:
            try:
                ueba_result = self.ueba_scorer.score(event)
                ueba_score_val = ueba_result.score
            except Exception as exc:
                log.error("ueba_scoring_failed", event_id=event.event_id, error=str(exc))

        # ----------------------------------------------------------------
        # Stage 5: Confidence Engine (pre-LightGBM)
        # At this point we don't have lgbm_score yet — compute a preliminary
        # confidence to decide whether to run the expensive LightGBM.
        # ----------------------------------------------------------------
        pre_confidence = self.confidence_engine.compute(
            event_id=event.event_id,
            sigma_score=sigma_score,
            ae_score=ae_normalized,
            if_score=if_normalized,
            lgbm_score=0.0,  # not yet
            ti_score=ti_score,
            ueba_score=ueba_score_val,
            rule_techniques=rule_techniques,
        )

        # ----------------------------------------------------------------
        # Stage 6: LightGBM (gated: only when preliminary confidence > 0.20)
        # ----------------------------------------------------------------
        campaign_link_prediction = None
        lgbm_score = 0.0
        predicted_technique: str | None = None

        if (pre_confidence.score >= 0.20 or bool(rule_matches) or ae_is_anomalous or anomaly_score_obj.is_anomalous) and self.lightgbm_model is not None:
            try:
                campaign_link_prediction = predict_with_shap(self.lightgbm_model, fv, prev_fv)
                lgbm_score = campaign_link_prediction.predicted_probability
                predicted_technique = campaign_link_prediction.predicted_class
            except Exception as exc:
                log.error("lgbm_classification_failed", event_id=event.event_id, error=str(exc))

        # ----------------------------------------------------------------
        # Stage 7: Final Confidence Engine (with LightGBM score)
        # ----------------------------------------------------------------
        final_confidence = self.confidence_engine.compute(
            event_id=event.event_id,
            sigma_score=sigma_score,
            ae_score=ae_normalized,
            if_score=if_normalized,
            lgbm_score=lgbm_score,
            ti_score=ti_score,
            ueba_score=ueba_score_val,
            predicted_technique=predicted_technique,
            rule_techniques=rule_techniques,
        )

        is_flagged = final_confidence.is_flagged or bool(rule_matches) or ae_is_anomalous or anomaly_score_obj.is_anomalous

        return DetectionResult(
            event_id=event.event_id,
            timestamp=event.timestamp,
            src_entity=event.src_entity,
            dst_entity=event.dst_entity,
            rule_matches=rule_matches,
            anomaly_score=anomaly_score_obj,
            campaign_link_prediction=campaign_link_prediction,
            campaign_link_probability=lgbm_score if lgbm_score > 0 else None,
            is_flagged=is_flagged,
            # New enhanced fields
            confidence_score=final_confidence.score,
            autoencoder_score=ae_normalized if ae_normalized > 0 else None,
            ueba_score=ueba_score_val if ueba_score_val > 0 else None,
            threat_intel_score=ti_score if ti_score > 0 else None,
            severity=final_confidence.severity,
            kill_chain_stage=final_confidence.kill_chain_stage,
        )

    def reset_entity_windows(self) -> None:
        """Clear all entity sliding windows (call between separate ingestion runs)."""
        self._entity_windows.clear()
        log.debug("entity_windows_reset")
