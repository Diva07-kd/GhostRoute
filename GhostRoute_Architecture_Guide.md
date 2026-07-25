# GhostRoute — Architecture, Data Workflows, and Testing Guide

## Executive Summary

**GhostRoute** is an enterprise-grade, multi-stage lateral-movement detection and attack-path reconstruction pipeline. It processes heterogeneous security log sources (Active Directory EVTX, LANL NetFlow/Auth, Mordor APT replays, and GOAD lab telemetry), normalizes them into a unified canonical schema, extracts 60 multi-dimensional causal features, scores threats using a hybrid multi-stage ML/Rule ensemble, constructs a temporal interaction graph, reconstructs time-respecting lateral movement chains, and compiles analyst-ready evidence packets with SHAP attributions.

---

## High-Level System Architecture Diagram

```mermaid
flowchart TD
    subgraph Phase1["Phase 1: Ingestion & Normalization"]
        A1[Raw Logs: EVTX / LANL / Mordor / GOAD] --> A2[Adapter Registry & Parser]
        A2 --> A3[CanonicalEvent Schema Validation]
    end

    subgraph Phase2["Phase 2: Feature Engineering & Profiling"]
        A3 --> B1[EntityProfileStore Causal Tracking]
        B1 --> B2[Temporal Extractors 12d]
        B1 --> B3[Graph Centrality Extractors 15d]
        B1 --> B4[Behaviour Extractors 15d]
        B1 --> B5[Process Chain Extractors 10d]
        B2 & B3 & B4 & B5 --> B6[FeatureFusion & 60d FeatureVector]
    end

    subgraph Phase3["Phase 3: Multi-Stage Hybrid Detection Engine"]
        A3 & B6 --> C1[Stage 1: Sigma Rule Engine]
        B6 --> C2[Stage 2: Isolation Forest Anomaly Model]
        B6 --> C3[Stage 3: AutoEncoder Neural Scorer]
        A3 --> C4[Stage 4: Threat Intel Lookup]
        A3 --> C5[Stage 5: UEBA Behavioral Scorer]
        C1 & C2 & C3 & C4 & C5 --> C6[Pre-Classifier Confidence Gate]
        C6 -->|Score >= 0.20 or Flagged| C7[Stage 6: LightGBM Campaign Continuity Model]
        C1 & C2 & C3 & C4 & C5 & C7 --> C8[Stage 7: Probabilistic Evidence Confidence Model PECM]
    end

    subgraph Phase4["Phase 4: Entity-Interaction Graph Construction"]
        A3 & C8 --> D1[NetworkX MultiDiGraph Construction]
        D1 --> D2[Centrality & Topology Annotations]
        D2 --> D3[Precompute CCM Transition Matrix]
    end

    subgraph Phase5["Phase 5: Attack Path Reconstruction"]
        D3 --> E1[Time-Respecting DFS Traversal]
        E1 --> E2[Temporal Gap & Loop-Avoidance Constraints]
        E2 --> E3[Path Confidence Scoring & Priority Ranking]
    end

    subgraph Phase6["Phase 6: Evidence Compilation & SOAR"]
        E3 & C8 --> F1[SHAP Attribution Re-join]
        F1 --> F2[Multi-Term Risk Scoring & Tiering]
        F2 --> F3[Analyst Timeline Narrative Generation]
        F3 --> F4[SOAR Playbook Automation Triggers]
    end

    Phase1 --> Phase2 --> Phase3 --> Phase4 --> Phase5 --> Phase6
```

---

## Deep Phase-by-Phase Technical Breakdown

### Phase 1: Ingestion & Canonical Normalization Layer

The Ingestion layer ingests raw, disparate log formats from multi-vendor environments and transforms them into standard `CanonicalEvent` objects.

```
Raw Telemetry (JSON/EVTX/Text) ──► Adapter Parse ──► Field Extraction ──► UTC Timestamp Normalization ──► CanonicalEvent
```

* **Adapters Supported**:
  * `LanlAdapter`: Parses LANL Cyber Security Data Set (`auth.txt`, `redteam.txt`). Extract user principals (`U6`), host entities (`C1707`), logon types, and redteam technique labels.
  * `EvtxAdapter`: Parses Windows Event Logs in XML/JSON format (EventIDs 4624, 4625, 4688, 4768, 4769, 4697).
  * `MordorAdapter`: Parses Empire / Mordor pre-recorded APT threat simulation JSON datasets.
  * `GoadAdapter`: Parses Winlogbeat ECS-format JSON logs from Game of Active Directory vulnerable AD lab environments.
* **Canonical Fields**:
  * `event_id`: Unique UUIDv4 identifier.
  * `timestamp`: ISO 8601 UTC microsecond-precision timestamp.
  * `source_type`: Data source category (`lanl`, `evtx`, `mordor`, `goad`).
  * `src_entity` / `dst_entity`: Normalized actor and target entities (users, hostnames, IP addresses).
  * `event_type`: Standardized enum (`logon`, `logon_failed`, `process_create`, `kerberos_auth`, `service_install`, `network_connection`).
  * `logon_id`, `process_name`, `parent_process`, `command_line`, `technique_label`, `extra`.

---

### Phase 2: Multi-Dimensional Causal Feature Engineering & Fusion

GhostRoute computes 60 continuous, causal features per event without lookahead leakage. Features are divided into 5 distinct sub-vector domains:

```
                  ┌──► 1. Legacy Flat Features (8-dim)
                  ├──► 2. Temporal Features (12-dim)
CanonicalEvent ───┼──► 3. Graph-Structural Features (15-dim) ──► FeatureFusion ──► 60-dim FeatureVector
                  ├──► 4. Behavioural Features (15-dim)
                  └──► 5. Process Chain Features (10-dim)
```

1. **Legacy Flat Features (8-dim)**: Hour of day, day of week, off-hours flag, seconds since last event for source entity, source-destination pair prior count, process prior count, destination fanout, event type prior count.
2. **Temporal Features (12-dim)**: Authentication burst count (sliding window), failed login ratio, successful login ratio, mean interarrival time, login frequency, beaconing interval mean & std dev, time since last same user/host/lateral move, rapid re-authentication indicator, authentication entropy.
3. **Graph-Structural Features (15-dim)**: Host degree, in-degree, out-degree, betweenness centrality, closeness centrality, PageRank, centrality rank, shared neighbors, Jaccard similarity, graph distance, common parent hosts, entity revisit count, pivot host score, community membership, bridge node score.
4. **Behavioural Features (15-dim)**: Lateral movement speed, privilege escalation depth, credential reuse score, admin tool usage count, service creation frequency, process injection indicator, remote execution count, credential access frequency, unique destination/source count, session overlap score, host hopping rate, command diversity, Living-off-the-Land (LotL) score, reconnaissance activity score.
5. **Process Chain Features (10-dim)**: Process chain depth, parent process depth, child process count, ancestry entropy, command line similarity (Levenshtein/TF-IDF), process rarity, new process after login, service spawn depth, parent-child consistency, process transition probability.

* **Causal Profile Store (`EntityProfileStore`)**: Maintains streaming, strictly chronological state per entity to guarantee **zero lookahead data leakage**.

---

### Phase 3: Multi-Stage Hybrid Detection Engine & Ensemble

The Detection Engine evaluates events through a 7-stage detection pipeline:

```
Event + FeatureVector
       │
       ├──► Stage 1: Sigma Rule Engine (Pattern matching)
       ├──► Stage 2: Isolation Forest Anomaly Model (Unsupervised outlier scoring)
       ├──► Stage 3: AutoEncoder Neural Model (Reconstruction error scoring)
       ├──► Stage 4: Threat Intelligence Lookup (IoC / IP / hash matching)
       ├──► Stage 5: UEBA Behavioral Scorer (Baseline deviation)
       │
       ▼
Pre-Classifier Gate (Score >= 0.20 or Flagged)
       │
       ├──► YES ──► Stage 6: LightGBM Campaign Continuity Model + SHAP
       │
       ▼
Stage 7: Probabilistic Evidence Confidence Model (PECM)
       │
       ▼
DetectionResult (Final Confidence Score, Severity, Flagged Status)
```

* **Probabilistic Evidence Confidence Model (PECM)**: Combines multi-source evidence using weighted ensemble scoring, uncertainty attenuation penalties for missing log sources, and Platt scaling calibration:

$$\text{RawScore} = 0.25 \cdot C_{\text{ev}} + 0.20 \cdot C_{\text{corr}} + 0.15 \cdot C_{\text{graph}} + 0.15 \cdot C_{\text{time}} + 0.25 \cdot C_{\text{ccm}}$$

$$\text{Confidence} = \frac{1}{1 + e^{-(-10.0 \cdot \text{Score}_{\text{attenuated}} + 2.5)}}$$

---

### Phase 4: Entity-Interaction Graph Construction

Phase 4 constructs a directed temporal multigraph $G = (V, E)$ where nodes $V$ represent network entities (users, workstations, domain controllers) and edges $E$ represent directional events.

```
CanonicalEvents + Detections ──► NetworkX MultiDiGraph ──► Topology Centrality Annotations ──► Precomputed Transition Matrix
```

* **Node Attributes**: `node_type` (`user`, `workstation`, `domain_controller`, `server`), `degree`, `in_degree`, `out_degree`, `pagerank`, `betweenness`.
* **Edge Attributes**: `event_id`, `timestamp`, `event_type`, `is_flagged`, `confidence_score`, `rule_match_ids`, `anomaly_score`, `campaign_link_probability`.
* **Transition Matrix Precomputation**: For each pair of adjacent edges $(e_A, e_B)$ within a 4-hour temporal gap boundary, precomputes transition probabilities $P(e_B | e_A)$ using LightGBM and stores them in `next_edge_links`.

---

### Phase 5: Time-Respecting Lateral Movement Path Reconstruction

Reconstructs time-respecting, loop-free lateral movement chains across the interaction graph.

```
Annotated Graph ──► Seed Identification ──► Time-Respecting DFS Traversal ──► Loop & Gap Constraints ──► Route Ranking
```

* **Depth-First Search (DFS) Traversal**:
  1. **Seed Selection**: Identifies all flagged event edges as initial seeds.
  2. **Temporal Constraint**: Ensures $t_{i+1} > t_i$ and $(t_{i+1} - t_i) \le \text{max\_gap\_seconds}$ (default: 4 hours).
  3. **Loop Avoidance**: Prevents immediate 2-node cycles ($A \rightarrow B \rightarrow A$) and self-loops while permitting multi-stage enterprise pivots across central domain infrastructure.
  4. **Route Ranking (`AttackPathRanker`)**: Ranks reconstructed paths by combining path length, average confidence, rule evidence bonuses, and transition probabilities.

---

### Phase 6: Analyst-Ready Evidence Packet Compilation & SOAR

Phase 6 turns technical attack paths into analyst-ready reports and triggers automated response actions.

```
Reconstructed AttackPaths ──► SHAP Attribution Re-join ──► 4-Term Risk Scoring ──► Timeline Narrative Generator ──► SOAR Triggers
```

* **SHAP Re-join**: Maps top 3 feature attributions (`shap_top_features`) to every hop in the attack path.
* **Unified Risk Scoring (0–100)**:

$$\text{RiskScore} = (\text{Mean}(-\text{AnomalyScore}) \cdot 30) + (\text{AgreementRate} \cdot 40) + (\min(N_{\text{tech}}, 3) \cdot 10) + (\min(N_{\text{hops}}, 5) \cdot 4)$$

* **Risk Tiers**:
  * `Low`: Score < 30
  * `Medium`: 30 ≤ Score < 60
  * `High`: 60 ≤ Score < 85
  * `Critical`: Score ≥ 85
* **SOAR Playbook Engine**: Automatically executes response actions (e.g., host isolation, session revocation, honeytoken alert) based on risk thresholds and rule signatures.

---

### Phase 7: End-to-End Testing & Verification Infrastructure

The test suite validates data integrity, algorithm correctness, and zero lookahead leakage across 390 automated unit and integration tests.

```
                ┌──► Unit Tests: Adapters, Schema, Features (220+ tests)
pytest Suite ───┼──► Integration Tests: Detection, Graph, Reconstruction (120+ tests)
                └──► Leakage & Scalability Benchmarks (50+ tests)
```

* **Key Test Modules**:
  * [test_no_lookahead_leakage.py](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/tests/test_no_lookahead_leakage.py): Verifies strict causal timeline ordering (feature counters grow monotonically without future knowledge).
  * [test_detection_engine.py](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/tests/test_detection_engine.py): Tests multi-stage detection orchestration and gated classifier invocation.
  * [test_confidence_model.py](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/tests/test_confidence_model.py): Validates PECM mathematical scoring and Platt scaling.
  * [test_playbook_engine.py](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/tests/test_playbook_engine.py): Tests SOAR automation triggers.
  * [test_lightgbm_model.py](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/tests/test_lightgbm_model.py): Tests LightGBM training, prediction, and SHAP attribution fallback wrappers.

---

## End-to-End CLI Pipeline Command Workflow

Execute the full 6-phase GhostRoute workflow via CLI:

```bash
# 1. Phase 1: Log Ingestion & Canonical Normalization
uv run python -m ghostroute.cli ingest --source datasets/goad/goad_real.json --type goad --output out/goad_canonical.jsonl

# 2. Phase 2: Feature Engineering (60-dim Causal Features)
uv run python -m ghostroute.cli featurize --input out/goad_canonical.jsonl --output out/goad_features.jsonl

# 3. Phase 3: Multi-Stage Hybrid Detection Engine
uv run python -m ghostroute.cli detect --canonical out/goad_canonical.jsonl --features out/goad_features.jsonl --rules-dir rules/sigma --if-model models/isolation_forest_v2.joblib --lgbm-model models/lightgbm_v2.joblib --output out/goad_detections.jsonl

# 4. Phase 4: Entity-Interaction Graph Construction
uv run python -m ghostroute.cli build-graph --canonical out/goad_canonical.jsonl --detections out/goad_detections.jsonl --output out/goad_graph.json

# 5. Phase 5: Lateral Movement Attack Path Reconstruction
uv run python -m ghostroute.cli reconstruct --graph out/goad_graph.json --output out/goad_attack_paths.jsonl --min-hops 2

# 6. Phase 6: Analyst Evidence Packet Compilation
uv run python -m ghostroute.cli compile-evidence --paths out/goad_attack_paths.jsonl --detections out/goad_detections.jsonl --output out/goad_evidence.jsonl
```
