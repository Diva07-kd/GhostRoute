# GhostRoute — Phase 6 (Evidence Layer) Completion Report

**Project Title**: GhostRoute Evidence Layer  
**System Status**: All 281 Automated Tests Passing (`uv run pytest`) | E2E Evidence Compilation Verified on Real AD Telemetry (GOAD)  

---

## Data Lineage & Pipeline Architecture

The overall data flow from raw event capture down to investigator evidence compilation is shown below:

```text
       [Raw Event Telemetry] (JSON/EVTX/LANL)
                 │
                 ▼
       [CanonicalEvent Schema] (Standardized Entity/Timestamp/Type)  <-- Phase 1
                 │
                 ▼
       [Causal Feature Vector] (Causal State & Temporal Splits)      <-- Phase 2
                 │
                 ▼
       [DetectionResult JSONL] (Rule Matches + Anomaly + ML Pred)    <-- Phase 3
                 │
                 ▼
     [ nx.MultiDiGraph JSON ] (Annotated Node & Event Edges)         <-- Phase 4
                 │
                 ▼
       [ AttackPath Sequence ] (DFS Traversal & Corrected Scores)    <-- Phase 5
                 │
                 ▼
       [EvidencePacket JSONL ] (Enriched SHAP, ATT&CK, Narrative)    <-- Phase 6 (This Phase)
```

---

## 1. Accomplishments & Implemented Designs

### 1. Unified Schema (`HopEvidence` and `EvidencePacket`)
- `HopEvidence` contains: `event_id`, `src_entity`, `dst_entity`, `timestamp`, `rule_match_ids`, `rule_derived_technique`, `ml_predicted_technique`, `ml_agreement`, `shap_top_features`, and `anomaly_score`.
- `EvidencePacket` bundles the hops sequence with: `attack_techniques_observed`, `risk_score`, `risk_tier`, `narrative`, `entry_point`, `terminal_point`, and `time_span_seconds`.

### 2. SHAP Re-Join Lineage (Constraint 1)
- Avoided bloating graph edges in Phase 4/5. 
- Implemented `load_detection_results_by_event_id` and `lookup_shap_features` in [`src/ghostroute/evidence/shap_rejoin.py`](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/evidence/shap_rejoin.py) to map back to original detections.
- Graceful degradation: Missing event ID lookups set `shap_top_features` to `None` with a warning, rather than crashing.

### 3. ML/Signature Agreement Case Handling (Constraint 2)
- Categorizes each hop's ML/Signature relationship into:
  - `"agrees"`: Rules match AND ML predicts the same technique code.
  - `"disagrees"`: Rules match AND ML predicts a different class (benign or a different technique).
  - `"rule_only"`: Rules match, but ML has no prediction.
  - `"anomaly_only"`: No rule matches, but ML classification flags it.
- Dynamically words narrative text based on these cases to flag ML/signature contradictions clearly.

### 4. Deterministic Narrative Generator (Constraint 3)
- Templated deterministic timeline generation in [`src/ghostroute/evidence/narrative.py`](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/evidence/narrative.py).
- Verified by exact string equality tests, ensuring pure Python determinism.

---

## 2. Technical Investigation of Review Items

### Item 1: Why are all 4,878 packets Medium risk?
- **Analysis**: All paths reconstructed from the GOAD dataset are exactly 2 hops long due to dataset structure and temporal gap filtering.
- **Score calculation**:
  - `length_term = 2 hops * 4.0 = 8.0`
  - `diversity_term = 1 unique prediction (T1003.001) * 10.0 = 10.0`
  - `agreement_term = 0.0` (ML predicts `T1003.001` LSASS dumping, whereas rules flag `T1558.003` Kerberoasting, leading to a `"disagrees"` case).
  - `anomaly_term = Mean(-anomaly_score) * 30.0`. Anomaly scores are in the `-0.65` to `-0.75` range, contributing `~21.0` points.
  - **Total raw score**: `~39.0` (falling precisely within the `30.0` to `60.0` Medium risk threshold).
- **Conclusion**: The risk scoring behaves consistently and correctly given the path characteristics. 

### Item 2: Why are the SHAP values all `0.0` in the example?
- **Analysis**: The observed prediction probability equals the uniform prior (≈1/11), and the resulting SHAP explanation contains zero-valued feature contributions for this sample. This suggests the model found no feature contributions beyond the baseline expectation for this prediction. Further inspection of the trained LightGBM model (for example, tree traversal or leaf index analysis) would be required to determine whether no effective splits influenced the prediction or whether the contributions cancelled relative to the expected value.

### Item 3: Narrative/JSON Wording Mismatch
- **Fix**: Updated [`src/ghostroute/evidence/narrative.py`](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/evidence/narrative.py) to differentiate the `"disagrees"` case:
  - If ML predicted `"benign"`: `"was flagged by rule(s), but the ML classifier disagreed, scoring this event as likely benign."`
  - If ML predicted a different technique (e.g., `"T1003.001"`): `"was flagged by rule(s), but the ML classifier disagreed, predicting technique T1003.001 instead."`
- Fulfills the exact consistency requirement.

---

## 3. Real Dataset Evidence Summary Statistics

Compiled E2E evidence packets for the Active Directory lab (GOAD) dataset using **Model Version v2** (`models/isolation_forest_v2.joblib`, `models/lightgbm_v2.joblib`):

| Metric | Value |
| --- | --- |
| Input Path File | `out/goad_attack_paths.jsonl` |
| Input Detection File | `out/goad_detections.jsonl` |
| Output Packets File | `out/goad_evidence.jsonl` |
| **Model Versions** | **`isolation_forest_v2.joblib` / `lightgbm_v2.joblib`** |
| **Distinct ATT&CK Techniques** | **`T1003.001` (LSASS Dumping), `T1558.003` (Kerberoasting)** |
| Total Evidence Packets | **4,878** |
| Mean Hops | 2.0 |
| Mean Risk Score | 38.64 |
| Risk Tiers | Low: 0 \| Medium: 4,878 \| High: 0 \| Critical: 0 |
| SHAP Re-join Failures | **0** |
| Consensus "agrees" Hops | 0 / 9,756 (0%) |
| Consensus "disagrees" Hops | 4,878 / 9,756 (50.0%) |
| Anomaly-only Hops | 4,878 / 9,756 (50.0%) |
| Rule-only Hops | 0 / 9,756 (0%) |

---

## 4. Limitations & Future Scope

While E2E pipeline execution is successful, the current GOAD benchmark telemetry highlights the following constraints:
- **Path Length Constriction**: Traversal on the current dataset yielded exclusively 2-hop chains due to temporal spacing in logs or network connection parameters.
- **Risk Score Compression**: Because all paths are 2 hops long and lack rule/ML consensus, they reside exclusively in the **Medium** tier. No High or Critical alerts were surfaced.
- **Future Validation**: Demonstrating the Reconstruction Engine against longer, multi-stage campaigns (e.g., custom CALDERA scenarios, Atomic Red Team scripts, or Mordor multi-day attack simulations) will expose complex pathways and trigger the High/Critical thresholds.

---

## 5. Automated Verification Results

All 281 tests pass cleanly:
```text
tests/test_evidence_schema.py::test_hop_evidence_validation PASSED
tests/test_evidence_schema.py::test_evidence_packet_serialization PASSED
tests/test_shap_rejoin.py::test_shap_rejoin_graceful_missing_and_success PASSED
tests/test_attack_context_enrichment.py::test_enrich_techniques_known_and_unknown PASSED
tests/test_risk_scoring.py::test_risk_scoring_directional_and_tiers PASSED
tests/test_narrative_three_cases.py::test_narrative_case_phrasings PASSED
tests/test_narrative_exact_output.py::test_exact_narrative_matching PASSED
tests/test_evidence_build_pipeline.py::test_evidence_build_pipeline_integration PASSED
================= 281 passed, 1 skipped, 1 warning in 19.10s ==================
```
