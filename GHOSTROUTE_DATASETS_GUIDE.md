# GhostRoute — Datasets & Data Pipelines Guide

This document provides a comprehensive technical overview of all **12 datasets** integrated into GhostRoute for model training, baseline profiling, graph correlation, and attack path evaluation.

---

## 📊 Summary of GhostRoute Datasets

| Dataset | Format | Domain / Origin | Primary Purpose in GhostRoute | Key Event Types & Entities |
| :--- | :--- | :--- | :--- | :--- |
| **GOAD (Game of Active Directory)** | `.json` | Active Directory Lab Execution | Primary labeled ground-truth dataset for multi-hop lateral movement & Kerberoasting | Kerberos (`0x17`, `0x12`), NTLM auth, LDAP query, Process Creation (`cmd.exe`, `powershell.exe`) |
| **LANL Cyber Security Data** | `.txt` (CSV-style) | Los Alamos National Lab (1.4B events sample) | Benign baseline modeling for UEBA entity profiling & AutoEncoder anomaly detection | `auth.txt` (Logon/Logoff), `proc.txt` (Process Start/End), `redteam.txt` (Compromise ground truth) |
| **Mordor Threat Research** | `.json` / `.jsonl` | Open Threat Research Project (Sysmon) | Red-team execution traces (Mimikatz, PsExec, WMI execution) | Sysmon Event ID 1 (Process Create), ID 3 (Network Conn), ID 10 (ProcessAccess - LSASS) |
| **Real EVTX Logs** | `.evtx` (Binary) | Native Windows Event Logs | Parsing & testing binary EVTX adapter against real Windows logs | Event ID 4624 (Logon), 4625 (Failed Logon), 4688 (Process Creation), 4769 (TGS Request) |
| **AIT-LDS (AIT Log Dataset)** | `.json` / `.log` | Austrian Institute of Technology | Multi-domain enterprise logs for cross-domain model generalization | System syslog, audit logs, network flows, user interactive sessions |
| **CloudTrail** | `.json` | AWS Cloud Infrastructure Logs | Cloud threat detection & cross-boundary lateral movement | `ConsoleLogin`, `AssumeRole`, `CreateUser`, `ModifySecurityGroupRules` |
| **Suricata IDS** | `.json` (`eve.json`) | Network Intrusion Detection System | Network-level alert correlation & edge enrichment | `alert`, `http`, `dns`, `tls`, `ssh` network flow metadata |
| **Zeek (Bro)** | `.tsv` / `.json` | Network Security Monitor | Host-to-host network connection graph construction | `conn.log` (IP source/dest), `dns.log`, `kerberos.log`, `smb.log` |
| **Enterprise Samples** | `.json` | Synthetic High-Fidelity Enterprise Logs | Multi-stage campaign simulation & stress testing | Endpoint events, domain controller syncs, VPN logins |
| **Raw Enterprise** | `.json` / `.log` | Raw Enterprise Log Ingestion | Testing edge-case schema mappings & fallback adapters | Mixed unstructured syslog and JSON enterprise telemetry |
| **Attack Test Logs** | `attack_test_logs.json` | Synthetic Attack Suite | Automated unit test suite execution (`pytest`) | Pre-packaged multi-hop attack graphs (Initial Access → Admin escalation) |
| **Benchmark Suite** | Various | Synthetic Scaling Datasets | CPU, memory, and scaling performance profiling | Scaled graphs (1,000 to 100,000 nodes/edges) |

---

## 🛠 Dataset Deep Dive & Ingestion Workflow

### 1. GOAD (Game of Active Directory)
- **Path:** [`datasets/goad/goad_real.json`](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/datasets/goad/goad_real.json)
- **Description:** Generated from simulated red-team attacks against a full Active Directory lab consisting of multiple Domain Controllers (`DC01$`, `DC02$`), member servers (`MEEREEN.essos.local`), and domain users (`U20`, `Administrator`).
- **Used for:** Training the LightGBM multi-task classifier to predict lateral movement hop probabilities and technique tags (`T1558.003`, `T1021.002`).

### 2. LANL Cyber Security Data
- **Path:** [`datasets/lanl/`](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/datasets/lanl/) (`auth.txt`, `proc.txt`, `redteam.txt`)
- **Description:** Real enterprise network authentication logs from Los Alamos National Laboratory. Contains millions of normal authentication events and labeled red-team compromise timestamps.
- **Used for:** Training the **AutoEncoder Anomaly Detector** and **UEBA Entity Baseline model** to establish normal behavior bounds for user accounts and machine hosts.

### 3. Mordor Threat Research Dataset
- **Path:** [`datasets/mordor/mordor_real.json`](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/datasets/mordor/mordor_real.json)
- **Description:** Structured Sysmon event logs recorded during atomic red-team tests (e.g. Mimikatz LSASS dumping, PsExec service creation, WMI remote execution).
- **Used for:** Training threat detection rules and validating graph edge reconstruction for process-to-process and host-to-host attack links.

### 4. Real EVTX Windows Event Logs
- **Path:** [`datasets/evtx/LM_impacket_docmexec_mmc_sysmon_01.evtx`](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/datasets/evtx/LM_impacket_docmexec_mmc_sysmon_01.evtx)
- **Description:** Real binary Windows XML/EVTX log files capturing lateral movement via Impacket tools (`dcomexec`, `wmiexec`, `psexec`).
- **Used for:** Validating the native Python `evtx` parser (`evtx_adapter.py`) to convert binary EVTX structures directly into GhostRoute `CanonicalEvent` models.

---

## 🔄 Data Pipeline Architecture (Raw Data ➔ Canonical Model ➔ ML Model)

```
[ Raw File (EVTX / JSON / TXT / CSV) ]
                  │
                  ▼
   [ Specific Adapter Ingestion ]
   (evtx_adapter.py / caldera_adapter.py / enterprise_adapter.py)
                  │
                  ▼
   [ CanonicalEvent Normalization ]
   - Event ID, Timestamp, Source Entity, Target Entity
   - Event Type (process_creation, kerberos_auth, logon, network_conn)
   - Raw attributes & metadata dictionary
                  │
                  ▼
   [ Feature Extraction & Vectorization ]
   (ghostroute/features/featurize.py)
   - One-hot / Target encoded categorical attributes
   - TF-IDF process command-line tokenization
   - Numerical frequency, temporal delta, & anomaly vector assembly
                  │
                  ▼
   [ ML Inference & Rule Evaluation ]
   - AutoEncoder (Anomaly Score)
   - LightGBM (Technique & Link Probability)
   - Sigma Rule Engine (Sigma & Elastic Rule Matches)
                  │
                  ▼
   [ Reconstructed Attack Graph ]
```
