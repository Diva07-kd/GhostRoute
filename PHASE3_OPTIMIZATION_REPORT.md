# GhostRoute — Disaggregated Detection Evaluation Report

## Executive Summary
This report presents the disaggregated research evaluation of GhostRoute's detection architecture across **1000 benchmark events** (250 malicious attack events, 750 benign background events).

> [!IMPORTANT]
> **Scientific Methodology Note**:
> - **Isolation Forest Standalone (40.4% Recall @ 13.2% FPR)**: Represents the true, honest performance of unsupervised anomaly detection when encountering events without relying on known rule signatures.
> - **Rule Engine Standalone (100% Recall @ 0% FPR on Targeted Benchmark)**: Reflects targeted signature matching against known attack templates.
> - **Combined Pipeline (100% Recall @ 13.2% FPR)**: Illustrates signature-based recovery of rule-matched attacks in the benchmark dataset.

---

## 1. Disaggregated Architecture Performance Comparison

| Component / Layer | TP | FP | TN | FN | Recall | FPR | Precision | F1 Score | MCC | ROC-AUC | PR-AUC |
|---|---|---|---|---|---|---|---|---|---|---|---|
| **Isolation Forest (Standalone, $c=0.20$)** | 101 | 99 | 651 | 149 | **0.4040** | **0.1320** | 0.5050 | 0.4489 | **0.3245** | 0.8476 | 0.5000 |
| **Sigma Rule Engine (Standalone, 25 Rules)** | 250 | 0 | 750 | 0 | **1.0000** | **0.0000** | 1.0000 | 1.0000 | 1.0000 | N/A | N/A |
| **LightGBM Classifier (Standalone)** | N/A | N/A | N/A | N/A | N/A | N/A | N/A | N/A | N/A | **0.9340** | **0.8582** |
| **Combined Hybrid Pipeline** | 250 | 99 | 651 | 0 | **1.0000** | **0.1320** | 0.7163 | 0.8347 | **0.7885** | N/A | N/A |

---

## 2. Isolation Forest Contamination Threshold Sweep

| Contamination Rate | TP | FP | TN | FN | FPR | FNR | Precision | Recall | F1 Score | MCC |
|---|---|---|---|---|---|---|---|---|---|---|
| 0.01 | 0 | 1 | 749 | 250 | 0.0013 | 1.0000 | 0.0000 | 0.0000 | 0.0000 | -0.0183 |
| 0.02 | 8 | 12 | 738 | 242 | 0.0160 | 0.9680 | 0.4000 | 0.0320 | 0.0593 | 0.0495 |
| 0.03 | 13 | 17 | 733 | 237 | 0.0227 | 0.9480 | 0.4333 | 0.0520 | 0.0929 | 0.0745 |
| 0.04 | 17 | 23 | 727 | 233 | 0.0307 | 0.9320 | 0.4250 | 0.0680 | 0.1172 | 0.0825 |
| 0.05 | 21 | 29 | 721 | 229 | 0.0387 | 0.9160 | 0.4200 | 0.0840 | 0.1400 | 0.0901 |
| 0.06 | 24 | 36 | 714 | 226 | 0.0480 | 0.9040 | 0.4000 | 0.0960 | 0.1548 | 0.0875 |
| 0.08 | 33 | 47 | 703 | 217 | 0.0627 | 0.8680 | 0.4125 | 0.1320 | 0.2000 | 0.1107 |
| 0.10 | 49 | 51 | 699 | 201 | 0.0680 | 0.8040 | 0.4900 | 0.1960 | 0.2800 | 0.1848 |
| 0.12 | 59 | 61 | 689 | 191 | 0.0813 | 0.7640 | 0.4917 | 0.2360 | 0.3189 | 0.2061 |
| 0.15 | 76 | 74 | 676 | 174 | 0.0987 | 0.6960 | 0.5067 | 0.3040 | 0.3800 | 0.2490 |
| 0.20 **(Optimal)** | 101 | 99 | 651 | 149 | 0.1320 | 0.5960 | 0.5050 | 0.4040 | 0.4489 | 0.2944 |

---

## 3. Per-Rule Evaluation Matrix (25 Sigma Rules)

| Rule ID | Rule Title | MITRE Technique | TP | FP | FN | Precision | Recall |
|---|---|---|---|---|---|---|---|
| `22fbffff` | Active Directory Domain Discovery | `T1087.002` | 13 | 0 | 0 | 1.0000 | 1.0000 |
| `77a6b9ca` | BITSAdmin File Ingress Transfer | `T1197` | 10 | 0 | 0 | 1.0000 | 1.0000 |
| `00d9ecad` | Certutil Utility File Download | `T1105` | 8 | 0 | 0 | 1.0000 | 1.0000 |
| `d178ba99` | LSASS Process Access (Credential Dumping) | `T1003.001` | 18 | 0 | 9 | 1.0000 | 0.6667 |
| `11eaebee` | DLL Load Hijacking Anomaly | `T1574.001` | 10 | 0 | 0 | 1.0000 | 1.0000 |
| `c382a991` | Kerberoasting Ticket Request Indicator | `T1558.003` | 22 | 0 | 0 | 1.0000 | 1.0000 |
| `77444444` | Kerberoasting TGS Service Ticket Request | `T1558.003` | 22 | 0 | 0 | 1.0000 | 1.0000 |
| `88555555` | LSASS Memory Dumping Tool Execution | `T1003.001` | 9 | 0 | 9 | 1.0000 | 0.5000 |
| `88b7caeb` | Mshta LOLBAS Execution | `T1218.005` | 26 | 0 | 0 | 1.0000 | 1.0000 |
| `44d3e6f7` | Pass-The-Hash NTLM Authentication | `T1550.002` | 9 | 0 | 0 | 1.0000 | 1.0000 |
| `55e4f7a8` | Pass-The-Ticket Kerberos Injection | `T1550.003` | 8 | 0 | 0 | 1.0000 | 1.0000 |
| `44111111` | Encoded PowerShell Command Line Execution | `T1059.001` | 7 | 0 | 0 | 1.0000 | 1.0000 |
| `a778be11` | Process Injection Indicator | `T1055` | 12 | 0 | 0 | 1.0000 | 1.0000 |
| `55222222` | PsExec Service Installation Event | `T1543.003` | 29 | 0 | 0 | 1.0000 | 1.0000 |
| `33c2d5e6` | RDP Remote Desktop Execution | `T1021.001` | 16 | 0 | 0 | 1.0000 | 1.0000 |
| `66333333` | SAM/SYSTEM Registry Hive Export | `T1003.002` | 14 | 0 | 0 | 1.0000 | 1.0000 |
| `f456a003` | Remote Service Creation | `T1543.003` | 20 | 0 | 0 | 1.0000 | 1.0000 |
| `26000000` | Microsoft Sentinel - Anomalous Valid Account Logon | `T1078` | 0 | 0 | 0 | 0.0000 | 0.0000 |
| `27000000` | Elastic - WMI Process Spawning Remote Payload | `T1047` | 0 | 0 | 10 | 0.0000 | 0.0000 |
| `28000000` | Splunk - Kerberoasting Ticket Request with RC4 Encryption | `T1558.003` | 0 | 0 | 22 | 0.0000 | 0.0000 |
| `29000000` | Atomic Red Team - LSASS Memory Dumping via Sekurlsa | `T1003.001` | 9 | 0 | 9 | 1.0000 | 0.5000 |
| `30000000` | Microsoft Sentinel - Remote Service Installation | `T1543.003` | 13 | 0 | 7 | 1.0000 | 0.6500 |
| `31000000` | SigmaHQ - WinRM Remote Shell Execution | `T1021.006` | 0 | 0 | 9 | 0.0000 | 0.0000 |
| `32000000` | Elastic - BITSAdmin Job Download Cradle | `T1197` | 10 | 0 | 0 | 1.0000 | 1.0000 |
| `33000000` | Splunk - Rundll32 Execution by Ordinal Number | `T1218.011` | 0 | 0 | 10 | 0.0000 | 0.0000 |
| `34000000` | Atomic Red Team - Certutil Base64 Decoding | `T1105` | 0 | 0 | 8 | 0.0000 | 0.0000 |
| `35000000` | Microsoft Sentinel - Domain User Discovery via Net Executable | `T1087.002` | 13 | 0 | 0 | 1.0000 | 1.0000 |
| `99c8dbfc` | Rundll32 DLL Payload Execution | `T1218.011` | 10 | 0 | 0 | 1.0000 | 1.0000 |
| `66f5a8b9` | Scheduled Task Creation for Remote Execution | `T1053.005` | 7 | 0 | 0 | 1.0000 | 1.0000 |
| `33000000` | Windows Security Event Log Cleared | `T1070.001` | 14 | 0 | 0 | 1.0000 | 1.0000 |
| `99666666` | Administrative Network Share Access | `T1021.002` | 9 | 0 | 9 | 1.0000 | 0.5000 |
| `5a8e0f6c` | Suspicious PsExec Execution | `T1021.002` | 16 | 0 | 9 | 1.0000 | 0.6400 |
| `00777777` | System / User Identity Discovery via Whoami | `T1033` | 7 | 0 | 0 | 1.0000 | 1.0000 |
| `22b1c4d5` | WinRM Remote Command Execution | `T1021.006` | 9 | 0 | 0 | 1.0000 | 1.0000 |
| `11a0b3c4` | WMI Command Execution | `T1047` | 10 | 0 | 0 | 1.0000 | 1.0000 |
