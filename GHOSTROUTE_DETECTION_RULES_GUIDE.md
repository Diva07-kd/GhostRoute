# GhostRoute — Detection Rules & Sigma Engine Guide

This document provides a comprehensive technical overview of all **35+ Sigma detection rules** integrated into GhostRoute, along with details on the **Sigma Rule Parser Engine**, field modifiers, and MITRE ATT&CK technique mappings.

---

## 🛡 Summary of Active Detection Rules in GhostRoute

All rules reside in the [`rules/sigma/`](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/rules/sigma) directory in YAML format.

| Rule File | Rule Title | Level | MITRE Technique | Primary Match Logic |
| :--- | :--- | :--- | :--- | :--- |
| `kerberoasting_ticket.yml` | Kerberoasting TGS Service Ticket Request | **HIGH** | `T1558.003` | Event `kerberos_auth` OR `command_line` contains `kerberoast` |
| `kerberoasting_indicator.yml` | Kerberoasting Activity Indicator | **MEDIUM** | `T1558.003` | Event `kerberos_auth` with RC4 ticket encryption (`0x17`) |
| `rule_28_splunk_kerberoasting_spn.yml` | Splunk - Kerberoasting Ticket Request | **HIGH** | `T1558.003` | Event `kerberos_auth` + `command_line` contains `0x17` |
| `credential_dumping.yml` | Credential Dumping via Mimikatz | **HIGH** | `T1003` | `command_line` contains `sekurlsa`, `lsadump`, or `logonpasswords` |
| `rule_29_atomic_mimikatz_lsass.yml` | Atomic Red Team - Mimikatz LSASS Dump | **HIGH** | `T1003.001` | `command_line` contains `mimikatz` OR `lsass.exe` access |
| `registry_credential_dump.yml` | Registry Credential Hive Save | **HIGH** | `T1003.002` | `command_line` contains `reg save hklm\sam` or `reg save hklm\system` |
| `lsass_process_access.yml` | Suspicious LSASS Process Handle Access | **HIGH** | `T1003.001` | Sysmon Event ID 10 targeting `lsass.exe` |
| `pass_the_hash.yml` | Pass-the-Hash Authentication | **HIGH** | `T1550.002` | `command_line` contains `pth` or NTLM hash authentication flags |
| `pass_the_ticket.yml` | Pass-the-Ticket / Kerberos Ticket Injection | **HIGH** | `T1550.003` | `command_line` contains `ptt` or `kerberos::ptt` |
| `wmi_execution.yml` | WMI Process Execution | **MEDIUM** | `T1047` | `process_name` = `wmic.exe` OR `command_line` contains `wmic process call` |
| `rule_27_elastic_wmi_lateral_execution.yml`| Elastic - WMI Lateral Process Execution | **HIGH** | `T1047` | `command_line` contains `wmic /node:` |
| `ps_exec_service_install.yml` | PsExec Service Installation | **HIGH** | `T1569.002` | Service installation of `PSEXESVC.exe` (Event ID 7045) |
| `suspicious_psexec.yml` | Suspicious PsExec Execution | **HIGH** | `T1021.002` | `command_line` contains `psexec` or IPC$ share access |
| `remote_service_creation.yml` | Remote Service Creation | **HIGH** | `T1569.002` | `sc.exe create` targeting remote host `\\` |
| `rule_30_sentinel_remote_service_creation.yml` | Sentinel - Remote Service Creation | **HIGH** | `T1569.002` | `command_line` contains `sc.exe` and `create` |
| `winrm_connection.yml` | WinRM Remote PowerShell Connection | **MEDIUM** | `T1021.006` | WinRM connection to port `5985`/`5986` or `winrs.exe` |
| `rule_31_sigmahq_winrm_remote_shell.yml` | SigmaHQ - WinRM Remote Shell Execution | **HIGH** | `T1021.006` | `command_line` contains `winrs -r:` |
| `rdp_execution.yml` | Remote Desktop (RDP) Execution | **MEDIUM** | `T1021.001` | RDP connection to port `3389` or `mstsc.exe` execution |
| `powershell_obfuscation.yml` | Encoded/Obfuscated PowerShell Execution | **HIGH** | `T1059.001` | `command_line` contains `-enc`, `-encodedcommand`, or `bypass` |
| `bitsadmin_download.yml` | Bitsadmin File Download | **MEDIUM** | `T1197` | `command_line` contains `bitsadmin /transfer` or `bitsadmin /create` |
| `rule_32_elastic_bitsadmin_download.yml` | Elastic - Bitsadmin BITS Download Job | **HIGH** | `T1197` | `command_line` contains `bitsadmin` and `http` |
| `certutil_download.yml` | Certutil File Download / Ingress Transfer | **MEDIUM** | `T1105` | `command_line` contains `certutil -urlcache -f` |
| `rule_34_atomic_certutil_decode.yml` | Atomic Red Team - Certutil Base64 Decode | **HIGH** | `T1140` | `command_line` contains `certutil -decode` |
| `mshta_execution.yml` | MSHTA Remote Script Execution | **HIGH** | `T1218.005` | `process_name` = `mshta.exe` with URL endpoint parameter |
| `rundll32_execution.yml` | Rundll32 Arbitrary DLL Execution | **MEDIUM** | `T1218.011` | `process_name` = `rundll32.exe` |
| `rule_33_splunk_rundll32_ordinal.yml` | Splunk - Rundll32 Execution by Ordinal | **HIGH** | `T1218.011` | `command_line` contains `rundll32` and `,#` |
| `scheduled_tasks.yml` | Scheduled Task Creation | **MEDIUM** | `T1053.005` | `command_line` contains `schtasks /create` |
| `active_directory_discovery.yml` | Active Directory Reconnaissance | **LOW** | `T1087.002` | `command_line` contains `net user /domain` or `net group /domain` |
| `rule_35_sentinel_net_user_discovery.yml` | Sentinel - Net User Domain Discovery | **LOW** | `T1087.002` | `command_line` contains `net user` |
| `whoami_discovery.yml` | Account Discovery via whoami | **LOW** | `T1033` | `process_name` = `whoami.exe` or `command_line` contains `whoami /all` |
| `security_log_cleared.yml` | Windows Event Audit Log Cleared | **HIGH** | `T1070.001` | Event ID `1102` (Security Log Cleared) or `wevtutil cl` |
| `dll_hijacking.yml` | Potential DLL Search Order Hijacking | **HIGH** | `T1574.001` | Process loading DLL from user `AppData` or `Temp` directory |
| `process_injection.yml` | Process Memory Injection | **HIGH** | `T1055` | CreateRemoteThread API call targeting foreign process |
| `suspicious_network_share.yml` | Suspicious Network Share Access (C$, ADMIN$) | **MEDIUM** | `T1021.002` | Access to hidden network shares `\\*\C$` or `\\*\ADMIN$` |
| `rule_26_sentinel_impossible_travel.yml` | Sentinel - Impossible Travel Anomaly | **HIGH** | `T1078` | Authentication events across distinct geo-locations in `< 5 mins` |

---

## ⚙️ GhostRoute Sigma Rule Engine Specification

### Rule File Format (`.yml`)
Rules follow standard Sigma specification syntax loaded via `ghostroute.detection.rules.sigma_loader`:

```yaml
title: Kerberoasting TGS Service Ticket Request
id: 77444444-3276-9hi3-5e2f-924418e10017
description: Detects service ticket requests with RC4 encryption or Rubeus kerberoast command flags.
level: high
tags:
  - attack.t1558.003
detection:
  selection1:
    event_type: kerberos_auth
  selection2:
    command_line|contains: 'kerberoast'
  condition: selection1 or selection2
```

### Supported Selection Field Modifiers
GhostRoute's rule evaluator parses field modifiers during `CanonicalEvent` stream matching:
- **`|contains`**: Case-insensitive substring matching (e.g., `command_line|contains: 'mimikatz'`)
- **`|startswith`**: Case-insensitive prefix matching (e.g., `process_name|startswith: 'powershell'`)
- **`|endswith`**: Case-insensitive suffix matching (e.g., `image|endswith: '\cmd.exe'`)
- **Exact Match**: Direct equality check (e.g., `event_type: 'kerberos_auth'`)

---

## 🎯 How Rule Matches Impact Machine Learning & Threat Ranking

When a `CanonicalEvent` triggers one or more Sigma rules:
1. **Rule Match Object**: A `RuleMatch` record is emitted containing `rule_id`, `rule_title`, and `attack_technique`.
2. **Feature Vector Encoding**: Rule hits are encoded as binary flag features (`has_sigma_hit=1.0`, `sigma_level_high=1.0`).
3. **Graph Risk Weighting**: Graph edge weight between `Source Entity` and `Target Entity` is updated based on rule severity.
4. **MITRE Matrix Aggregation**: The technique tag (e.g. `T1558.003`) increments the count in the 14-tactic MITRE risk summary card on the frontend UI.
