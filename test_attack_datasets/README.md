# GhostRoute Test Attack Datasets

This folder contains pre-packaged, high-fidelity multi-stage Active Directory attack telemetry datasets designed to test GhostRoute's threat ingestion, session correlation, and attack path reconstruction engines.

---

## Included Test Datasets

### 1. `apt29_campaign_telemetry.json` (Recommended JSON Dataset)
- **Attack Campaign**: **APT29 (Cozy Bear) Domain Controller Takeover**
- **Format**: JSON Event Stream
- **Path Sequence**:
  - `WKSTN-HR-04` (Initial Phishing Foothold)
  - ➔ `WKSTN-HR-04` (Encoded PowerShell Recon - `T1059.001`)
  - ➔ `DC01-PRIMARY.CORP.LOCAL` (Kerberoasting TGT Request - `T1558.003`)
  - ➔ `SERVER-APP-02` (Remote WMI Lateral Movement - `T1047`)
  - ➔ `SERVER-APP-02` (LSASS Credential Dumping - `T1003.001`)
  - ➔ `DC01-PRIMARY.CORP.LOCAL` (Pass-the-Hash SMB Admin Share - `T1021.002`)
  - ➔ `DC01-PRIMARY.CORP.LOCAL` (DCSync Directory Replication - `T1003.006`)

---

### 2. `lateral_movement_sweep.csv` (CSV Dataset)
- **Attack Campaign**: **Corporate Lateral Movement Sweep**
- **Format**: Structured CSV Log File
- **Path Sequence**:
  - `WKSTN-FINANCE-01` (Phishing Execution)
  - ➔ `JUMP-SERVER-02` (Remote Desktop RDP Transition - `T1021.001`)
  - ➔ `DB-SQL-01.CORP.LOCAL` (Administrative SMB Share Access - `T1021.002`)
  - ➔ `DB-SQL-01.CORP.LOCAL` (LSASS Memory Dump - `T1003.001`)
  - ➔ `DC02-BACKUP.CORP.LOCAL` (Remote Service Installation - `T1543.003`)

---

## How to Test GhostRoute with These Files

1. Open GhostRoute in your browser (`http://localhost:5173`).
2. Click the purple **`Import Telemetry`** button in the top right header of the **Active Investigations** page.
3. Drag and drop either `apt29_campaign_telemetry.json` or `lateral_movement_sweep.csv` from `test_attack_datasets/` into the upload zone.
4. Click **`Start Ingestion Pipeline`**.
5. GhostRoute's 6-phase pipeline will process the logs, build directed NetworkX topology graphs, run PECM Platt calibration, and display the attack paths on the dashboard and horizontal DAG graph!
