# GhostRoute — Architecture, Data Workflows, and Testing Guide

This guide provides a comprehensive overview of **GhostRoute**, a research-grade security operations center (SOC) lateral movement detection, reconstruction, and automated response platform. It details the complete architecture, data workflows, mathematical and ML algorithms, advanced modules, and clear step-by-step instructions for testing the project right now.

---

## 1. System Architecture & High-Level Data Flow

GhostRoute operates on a hybrid architecture combining signature detection, machine learning, temporal graph analysis, and autonomous active defense. Below is the end-to-end data lineage showing how raw security log streams are transformed into prioritized, actionable evidence for SOC investigators, and how automated SOAR actions are triggered:

```mermaid
flowchart TD
    subgraph DataSources ["Log Sources (Adapter Layer)"]
        EVTX[Windows EVTX / XML]
        LANL[LANL Cyber1 Auth & Proc]
        Mordor[Mordor Threat Datasets]
        GOAD[Game of Active Directory Telemetry]
        Enterprise[Sentinel / Elastic / Splunk / Atomic Red Team Logs]
    end

    subgraph CanonicalSchema ["Canonical Schema (Phase 1)"]
        CE[CanonicalEvent JSONL]
    end

    subgraph FeatureEngineering ["Feature Engineering (Phase 2)"]
        FE[Causal State Engine & FeatureVector JSONL]
    end

    subgraph DetectionEngine ["Detection Engine (Phase 3)"]
        Rules[1. 35 Sigma Rule Engine]
        IF[2. Isolation Forest Anomaly Scorer]
        LGBM[3. LightGBM Classifier + SHAP]
        Agg[Detection Engine Aggregator]
    end

    subgraph GraphReconstruction ["Graph & Traversal (Phases 4 & 5)"]
        GE[NetworkX MultiDiGraph Builder]
        RE[Temporal DFS Path Reconstruction Engine]
    end

    subgraph DecisionSupport ["Evidence & Confidence Models (Phase 6 / PECM)"]
        PECM[PECM Confidence Scoring & Calibration]
        Narrative[Deterministic Timeline Narrative Generator]
        Ranker[Route Ranker & Business Impact Prioritizer]
    end

    subgraph ActiveDefense ["SOAR & Containment (Autonomous SOAR)"]
        SOAR[Playbook Engine & Honeytoken Traps]
        Actions[AD Account Revocation / Host Firewall Isolation]
    end

    subgraph APIFrontend ["Web UI & API (Phase 7)"]
        Server[FastAPI Server]
        UI[HTML/CSS/JS Dashboard]
    end

    %% Data flow mapping
    EVTX -->|EvtxAdapter| CE
    LANL -->|LanlAdapter| CE
    Mordor -->|MordorAdapter| CE
    GOAD -->|GoadAdapter| CE
    Enterprise -->|Enterprise JSONL Ingestion| CE

    CE --> FE
    FE --> Agg
    CE --> Agg

    Rules --> Agg
    IF --> Agg
    LGBM --> Agg

    Agg -->|DetectionResult JSONL| GE
    CE --> GE

    GE -->|Annotated MultiDiGraph JSON| RE
    RE -->|Reconstructed Attack Paths| PECM
    Agg -->|SHAP Re-join Lineage| PECM

    PECM -->|Confidence-Enriched Paths| Ranker
    Ranker -->|Deduplicated & Prioritized Routes| Narrative
    Narrative -->|EvidencePacket JSONL| Server
    Narrative -->|EvidencePacket JSONL| SOAR
    
    SOAR -->|Triggers Action| Actions
    Server -->|Rest API| UI
```

---

## 2. Phase-by-Phase Deeper Technical Breakdown

### Phase 1: Ingestion & Canonical Schema
* **Purpose**: Resolves heterogeneity in security event logs by converting diverse log formats into a single, standardized schema contract: the `CanonicalEvent`.
* **Logical Contract**: The Adapter Layer is the *only* component that knows where data came from. Downstream code never operates on source-specific field names (e.g., Sysmon vs. EventID 4624). Naive datetimes are strictly rejected to prevent timezone alignment errors.
* **Core File**: [canonical_event.py](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/schema/canonical_event.py)
* **Key Components**:
  * `EvtxAdapter`: Normalizes Windows Event XML (Event IDs 4624, 4688, 4768, 7045, etc.).
  * `LanlAdapter`: Normalizes Los Alamos National Lab authentication and process logs.
  * `MordorAdapter`: Ingests Sysmon and Winlogbeat JSON threat-hunting records.
  * `GoadAdapter`: Parses ECS Winlogbeat JSON events from Game of Active Directory environments.
* **Data Contract**:
  * **Input**: Raw Log files (JSON, XML, or TXT).
  * **Output**: Normalized `CanonicalEvent` JSONL stream (UUID `event_id`, UTC `timestamp`, `source_type`, `src_entity`, `dst_entity`, `logon_id`, `process_name`, `parent_process`, `command_line`, `event_type`, `technique_label`, `extra`).

### Phase 2: Causal Feature Engineering
* **Purpose**: Extracts behavioral and temporal features.
* **Causal Constraint**: Enforces a strict *zero-lookahead guarantee*. When calculating feature states for an event at time $t$, calculations only use events from $t' \le t-1$, preventing future data leakage in machine learning tasks.
* **Core Files**: [feature_schema.py](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/features/feature_schema.py) and [feature_engineering.py](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/features/feature_engineering.py)
* **Key Features**:
  1. **Temporal Features**: `hour_of_day`, `day_of_week`, `is_off_hours` (non-business hours indicator).
  2. **Entity Frequency Profiles**: `seconds_since_last_event_for_src_entity`, `src_dst_pair_prior_count`, `process_prior_count_for_src_entity`, `dst_entity_fanout_for_src_entity` (unique targets contacted), and `event_type_prior_count_for_src_entity`.

### Phase 3: Detection Engine
* **Purpose**: Employs a defense-in-depth pipeline to score and tag events.
* **Core Files**: [rule_engine.py](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/detection/rules/rule_engine.py), [isolation_forest_model.py](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/detection/anomaly/isolation_forest_model.py), and [lightgbm_model.py](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/detection/classifier/lightgbm_model.py)
* **Pipeline Layers**:
  1. **Sigma Rule Engine**: Deterministic signature engine matching 35 vendor-neutral Sigma rules. Evaluates modifiers (e.g. `contains`, `startswith`, `endswith`) and complex boolean logic.
  2. **Isolation Forest Model**: Source-specific unsupervised anomaly scorer. Learns normal baseline behavior from historical features and scores outliers using a tuned contamination threshold ($c=0.20$).
  3. **LightGBM Classifier + SHAP**: Multi-class LightGBM classifier trained on MITRE ATT&CK labels. To save resources, it executes *only* if flagged by a Sigma rule or scored as anomalous by the Isolation Forest. Computes runtime SHAP importance values for the top 3 features to explain decisions.

### Phase 4: Graph Engine
* **Purpose**: Converts normalized canonical events and optional detection results into a spatial network representation.
* **Logical Contract**: Every event becomes a directed edge in a multi-graph. Local events (e.g. local process creation where `dst_entity` is null) update node attributes but do not create self-loop edges.
* **Core File**: [build.py](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/graph/build.py)
* **Key Components**:
  * `nx.MultiDiGraph`: Multi-graph keyed by `event_id` to prevent concurrent events between the same entity pair from overwriting each other.
  * Node Type Inference: Classifies nodes into `Account` vs. `Host` entities.
  * Query API: Time-sorted outgoing/incoming edge traversals (`get_outgoing_edges_sorted`, `get_incoming_edges_sorted`) and sliding time-window queries.
  * JSON Persistence: Serializes the graph using NetworkX node-link format.

### Phase 5: Reconstruction Engine
* **Purpose**: Traces and reconstructs complete multi-hop lateral movement pathways.
* **Algorithm**: Chronological, time-respecting Depth-First Search (DFS).
* **Core File**: [traversal.py](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/reconstruction/traversal.py)
* **Key Constraints**:
  1. **Bounded Temporal Window (`max_gap_seconds`)**: Suppresses false positives by rejecting links where the gap between consecutive hops exceeds a threshold (default: 4 hours).
  2. **Loop Avoidance**: Tracks visited entities per path to prevent infinite cycles (e.g., host A $\rightarrow$ host B $\rightarrow$ host A $\rightarrow$ host C).
  3. **Calibrated Path Scoring**: Combines linear scaling of matched rules on hops, negated Isolation Forest anomaly scores (converting negative raw scores into anomaly indicators), and path length bonuses.

### Phase 6: Evidence Layer
* **Purpose**: Aggregates raw findings into forensic evidence packets for investigators.
* **Core Files**: [shap_rejoin.py](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/evidence/shap_rejoin.py) and [narrative.py](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/evidence/narrative.py)
* **Key Components**:
  * **SHAP Re-join Lineage**: Pulls the rich SHAP feature descriptions back from Phase 3 detection results, avoiding graph database bloat in Phases 4 & 5.
  * **Consensus Analysis**: Compares signature rules and ML models to identify four states: `"agrees"`, `"disagrees"`, `"rule_only"`, and `"anomaly_only"`.
  * **Narrative timeline**: Uses deterministic logic to compile clean timeline narratives detailing how an attacker compromised the network, providing context for the SOC analyst.

---

## 3. Advanced Project Modules

Beyond the standard pipeline, GhostRoute integrates several specialized security systems to enhance detection fidelity, prioritize alerts, and execute responses:

### 1. Probabilistic Evidence Confidence Model (PECM)
* **Location**: [confidence_model.py](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/confidence/confidence_model.py)
* **Formulation**: Computes the final probability that a reconstructed attack route represents true lateral movement:
  
  $$\text{RawScore} = 0.25 C_{\text{ev}} + 0.20 C_{\text{corr}} + 0.15 C_{\text{graph}} + 0.15 C_{\text{time}} + 0.25 C_{\text{ccm}}$$

  Where:
  * $C_{\text{ev}}$ (Evidence Confidence): Weighted reliability of matched signatures.
  * $C_{\text{corr}}$ (Correlation Confidence): Average transition probability between hops.
  * $C_{\text{graph}}$ (Graph Connectivity): Penalizes loops ($-0.20$) or path disconnections ($-0.30$).
  * $C_{\text{time}}$ (Timeline Confidence): Decays exponentially as time gap increases:
    
    $$C_{\text{time}} = e^{-\frac{\Delta t_{\text{avg}}}{14400}}$$

  * $C_{\text{ccm}}$ (Campaign Continuity): Average probability that steps belong to the same campaign.
* **Calibration & Uncertainty**: Penalizes confidence if critical logs (Sysmon, Active Directory, or Firewall) are missing. Calibrates raw scores using **Platt Scaling** to ensure a mathematically bounded confidence value between $0.0$ and $1.0$.

### 2. Autonomous SOAR & Playbook Engine
* **Location**: [playbook_engine.py](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/soar/playbook_engine.py)
* **Capabilities**:
  * **Active Defense Honeytokens**: Implements decoy traps (fake Active Directory accounts, fake SPNs, dummy files). Interaction with these honeytokens overrides detection confidence to 1.0.
  * **Automated Containment Policies**: If alert confidence exceeds a threshold (default: 0.80), the engine immediately outputs containment instructions:
    * *AD Account Revocation*: Revokes Kerberos TGT and suspends the user.
    * *Host Containment*: Generates inbound/outbound local firewall block rules for target systems.

### 3. Business Impact & Route Ranker
* **Location**: [route_ranker.py](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/ranking/route_ranker.py) and [business_impact.py](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/ranking/business_impact.py)
* **Capabilities**:
  * **Asset Criticality**: Incorporates critical asset databases (e.g. Domain Controllers, financial systems). Paths targeting critical nodes receive elevated priority.
  * **Path Clustering & Deduplication**: Groups structurally similar pathways and suppresses redundant alarms.

### 4. Vector Store (Campaign Matching)
* **Location**: [vector_store.py](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/vectors/vector_store.py)
* **Capabilities**: Stores high-dimensional feature embeddings of attack paths. Allows analysts to perform semantic similarity searches to check if a new alert matches historical campaign techniques.

---

## 4. How to Test the Project Right Now

### 1. Verification of the Environment (Recommended First Step)
To ensure all modules, dependencies, and environments are correctly configured:
* Activate the local Python virtual environment:
  ```powershell
  .venv\Scripts\activate
  ```
* Run the complete test suite. The project has 390 automated unit and integration tests covering all phases:
  ```powershell
  uv run pytest
  ```
  *(Expected outcome: All 390 tests pass successfully in ~50 seconds).*

### 2. Running Individual Feature Tests
You can target specific modules for verification:
* **Test the PECM Confidence Model**:
  ```powershell
  uv run pytest tests/test_confidence_model.py
  ```
* **Test the SOAR Playbook Engine**:
  ```powershell
  uv run pytest tests/test_playbook_engine.py
  ```
* **Test the Feature Engineering Zero-Lookahead logic**:
  ```powershell
  uv run pytest tests/test_no_lookahead_leakage.py
  ```

---

## 5. End-to-End CLI Pipeline Walkthrough

Execute the following commands in your terminal to ingest raw data, extract features, detect attacks, build the network graph, reconstruct lateral paths, and serve the SOC dashboard.

### Step 1: Ingestion (Phase 1)
Convert raw Active Directory GOAD telemetry into canonical events:
```powershell
uv run python -m ghostroute.cli ingest --source datasets/goad/goad_real.json --type goad --output out/goad_canonical.jsonl
```

### Step 2: Causal Feature Engineering (Phase 2)
Extract zero-lookahead feature vectors:
```powershell
uv run python -m ghostroute.cli featurize --input out/goad_canonical.jsonl --output out/goad_features.jsonl
```

### Step 3: Attack Detection (Phase 3)
Run the 35 Sigma rules, Isolation Forest, and LightGBM classifier:
```powershell
uv run python -m ghostroute.cli detect --canonical out/goad_canonical.jsonl --features out/goad_features.jsonl --rules-dir rules/sigma --if-model models/isolation_forest_v2.joblib --lgbm-model models/lightgbm_v2.joblib --output out/goad_detections.jsonl
```

### Step 4: Graph Building (Phase 4)
Synthesize canonical events and detection results into an entity-interaction graph:
```powershell
uv run python -m ghostroute.cli build-graph --canonical out/goad_canonical.jsonl --detections out/goad_detections.jsonl --output out/goad_graph.json
```

### Step 5: Path Reconstruction (Phase 5)
Reconstruct temporal attack paths (requiring a minimum of 2 hops):
```powershell
uv run python -m ghostroute.cli reconstruct --graph out/goad_graph.json --output out/goad_attack_paths.jsonl --min-hops 2
```

### Step 6: Evidence Compilation (Phase 6)
Combine the paths with SHAP feature rejoins, consensus metrics, and narratives:
```powershell
uv run python -m ghostroute.cli compile-evidence --paths out/goad_attack_paths.jsonl --detections out/goad_detections.jsonl --output out/goad_evidence.jsonl
```

### Step 7: Launch the FastAPI SOC Server & Dashboard (Phase 7)
Launch the local web server to interactively explore the results:
```powershell
uv run python -m ghostroute.cli serve --host 127.0.0.1 --port 8000
```
* Once running, open your web browser and navigate to **`http://127.0.0.1:8000`** to view the interactive SOC dashboard, explore reconstructed graphs, and inspect forensic narratives!
* To review Swagger API docs, visit **`http://127.0.0.1:8000/docs`**.
