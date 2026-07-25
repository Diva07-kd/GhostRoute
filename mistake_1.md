# GhostRoute Architecture Refactoring — Phase 3 Design Correction (Mistake 1)

This document details **Mistake 1** in the initial design of GhostRoute Phase 3 and outlines the comprehensive refactoring undertaken to correct the architectural flaw.

---

## 1. The Design Mistake (Mistake 1)

### Original Architecture & Flaw
In the original implementation, the Phase 3 supervised Machine Learning classifier (LightGBM) was trained as a **multi-class classification model** to predict specific MITRE ATT&CK techniques (e.g., `T1003.001` LSASS credential dumping) for isolated individual events. 

```
[Raw Event] ──> [Feature Extraction] ──> [LightGBM Classifier] ──> Predicts MITRE Technique ID
```

**Why this was a fundamental research mistake:**
1. **Wrong Learning Objective**: Classifying isolated events to predict threat signatures (such as MITRE techniques) is the domain of signature rules (e.g., Sigma rules) and intrusion detection systems. It does not align with the core academic objective of GhostRoute, which is **reconstructing multi-stage lateral-movement paths and campaign routes across enterprise networks**.
2. **Lack of Relational Context**: Attacker lateral movement is inherent to event transitions (e.g., *compromise host A, then perform an SMB login to host B*). Single-event classifiers cannot learn sequence continuity or causal relationships.
3. **Noisy Ground Truth**: High-fidelity detection rules (Sigma) already flag techniques. Overlapping these with ML predictions of the same signatures yields redundant telemetry and high false-positive rates when normal system processes (like admin activity) trigger similar signatures.

---

## 2. The Refactored Solution: Campaign Continuity Model (CCM)

To align the ML model with the core path-reconstruction objective, we refactored the supervised learning pipeline to focus on **Transition Relationship Learning** via the **Campaign Continuity Model (CCM)**. 

Instead of asking:
> *"What MITRE technique is this event?"*

The model is trained to answer:
> *"What is the probability that event $E_B$ belongs to the same attack campaign as the preceding event $E_A$?"*

```
Canonical Events
       │
       ▼
Feature Engineering
       │
       ▼
Campaign Pair Generator ──> Constructs Pairs (E_A, E_B) within a time window
       │
       ▼
Campaign Continuity Model (CCM) ──> Predicts P(E_A -> E_B in same campaign)
       │
       ▼
Graph Builder ──> Precomputes Transition Matrix weights on edges
       │
       ▼
Weighted Path Traversal & Path Scoring
```

---

## 3. Comprehensive Log of Codebase Changes

Below is a detailed log of all modifications made across the GhostRoute codebase to resolve Mistake 1.

### 3.1. Feature Engineering & Training Data Generation (Phase 2 & 3)

#### [NEW] [pair_generator.py](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/features/pair_generator.py)
* Created a generator to construct chronological pairs $(E_A, E_B)$ within a sliding window (default 4 hours) sharing a user, host, or source/destination entity.
* Computes **20 relational and transition features**, including:
  * `time_gap_seconds`: Time difference between events.
  * `is_lateral_step`: Source of $E_B$ matches destination of $E_A$.
  * `same_actor` / `same_dst`: Actor or destination match.
  * Spatial network similarity (shared neighbors, shortest path length).
* Implemented clean ground-truth route labeling (`belongs_to_attack_chain` as `1.0` or `0.0`) by tracing events against known campaign routes (rather than using noisy heuristic rules).

#### [MODIFY] [featurize.py](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/features/featurize.py)
* Updated `FeatureVector` schema to expose event identifiers and entity mappings.
* Preserved backward compatibility for single-event anomaly detection feature extractions.

---

### 3.2. Machine Learning Pipeline (Phase 3)

#### [MODIFY] [lightgbm_model.py](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/detection/classifier/lightgbm_model.py)
* Changed the LightGBM classifier from multi-class to **binary classification** (`objective="binary"`).
* Refactored `fit_predict_and_shap` to fit the binary classifier on the 20-dimensional transition pair feature matrix.
* Updated SHAP values extraction to explain the transition classification decisions based on relational features rather than technique categories.

#### [MODIFY] [train_models.py](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/scripts/train_models.py)
* Refactored model training scripts to generate event pairs from LANL and GOAD datasets.
* Trained the binary LightGBM CCM model, generating **35,295 pairs** and saving the model to `models/lightgbm.joblib`.

---

### 3.3. Detection & Confidence Engine (Phase 3)

#### [MODIFY] [schema.py](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/detection/schema.py)
* Added `campaign_link_probability` to `DetectionResult` schema.
* Renamed `TechniquePrediction` to `CampaignLinkPrediction` to reflect transition-level campaign continuity classifications. The field in `DetectionResult` was updated to `campaign_link_prediction` (with validation aliases for backward compatibility).

#### [MODIFY] [confidence_engine.py](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/detection/confidence_engine.py)
* Refactored confidence logic to infer kill-chain stages (e.g., Lateral Movement, Actions on Objectives) from matched Sigma rules or default to `"Lateral Movement"` when CCM transition probabilities are high.

#### [MODIFY] [engine.py](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/detection/engine.py)
* Integrated the binary CCM classifier to score incoming logs against a rolling window of recent events on the same entities (providing local on-the-fly transition scores). Note that the primary global route scoring and campaign traversal rely on offline transition matrix precomputation inside the graph builder (Phase 4).

---

### 3.4. Graph Construction & Path Traversal (Phase 4 & 5)

#### [MODIFY] [build.py](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/graph/build.py)
* Precomputes transition weights for all candidate adjacent edges in the graph (offline transition precomputation).
* Edge attributes now store a `next_edge_links` mapping containing the CCM continuity probability.

#### [MODIFY] [traversal.py](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/reconstruction/traversal.py)
* Updated path traversal to retrieve edge transition weights precomputed on the graph.
* Added logic to prune redundant sub-paths, keeping only the longest contiguous lateral-movement campaigns.

#### [MODIFY] [scoring.py](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/reconstruction/scoring.py)
* Refactored the overall path scoring formula to prioritize campaign continuity:
  $$\text{Path Score} = 0.45 \times \text{Campaign Continuity} + 0.25 \times \text{Rule Evidence} + 0.20 \times \text{Anomaly Evidence} + 0.10 \times \text{Temporal Consistency}$$
  where Campaign Continuity is the **mean (average)** transition probability of the hops along the path, preventing long paths from being unfairly penalized.

---

### 3.5. Evidence Layer & Narrative Generation (Phase 6)

#### [MODIFY] [build.py](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/evidence/build.py)
* Compiled transition statistics and classified consensus agreements (`agrees`, `disagrees`, `rule_only`, `anomaly_only`, `ml_only`) based on Sigma rule activations and CCM transition confidence.

#### [MODIFY] [narrative.py](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/evidence/narrative.py)
* Updated narrative templates to generate human-readable threat descriptions highlighting CCM transition probability agreement.

---

### 3.6. API, Dashboard & UI layer

#### [MODIFY] [dashboard.py](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/api/routes/dashboard.py)
* Modified the `/dashboard`, `/evidence`, and `/paths` endpoints to compute and output campaign continuity, transition percentages, and consensus badge statistics.

#### [MODIFY] [evidence_panel.js](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/dashboard/static/views/evidence_panel.js)
* Updated the SOC dashboard frontend to display the new "Campaign Continuity" transition percentage and badge metrics instead of isolated event-level technique predictions.

---

## 4. Verification Results

All unit and integration tests (358 tests total) pass successfully, confirming that the new CCM transition-linking logic is fully functional and backward-compatible.

```powershell
uv run pytest
================ 358 passed, 1 skipped, 30 warnings in 19.56s =================
```
