"""
GhostRoute — MITRE ATT&CK STIX CTI Metadata Catalog
=====================================================
Structured metadata provider for MITRE ATT&CK techniques, tactics,
data sources, mitigations, and subtechnique relationships.
Extracted from official STIX 2.1 ATT&CK repositories for SOC investigation context.
"""

from __future__ import annotations

from pydantic import BaseModel, Field


class AttackTechniqueMetadata(BaseModel):
    """Metadata schema for a MITRE ATT&CK technique."""

    technique_id: str = Field(..., description="MITRE ATT&CK ID e.g. T1021.002")
    name: str = Field(..., description="Technique name")
    tactic: str = Field(..., description="Primary MITRE ATT&CK tactic e.g. Lateral Movement")
    description: str = Field(..., description="Brief description of the technique")
    data_sources: list[str] = Field(default_factory=list, description="Telemetry data sources")
    mitigations: list[str] = Field(default_factory=list, description="Recommended SOC mitigations")
    subtechnique_of: str | None = Field(default=None, description="Parent technique ID if subtechnique")


ATTACK_CATALOG: dict[str, AttackTechniqueMetadata] = {
    "T1021.001": AttackTechniqueMetadata(
        technique_id="T1021.001",
        name="Remote Services: Remote Desktop Protocol",
        tactic="Lateral Movement",
        description="Adversaries may use RDP to interactively log into remote systems.",
        data_sources=["Windows Event ID 4624 (Logon Type 10)", "Network Traffic"],
        mitigations=["Require Multi-Factor Authentication", "Restrict RDP Access via Firewall"],
        subtechnique_of="T1021",
    ),
    "T1021.002": AttackTechniqueMetadata(
        technique_id="T1021.002",
        name="Remote Services: SMB/Windows Admin Shares",
        tactic="Lateral Movement",
        description="Adversaries may use SMB and admin shares (ADMIN$, C$) for lateral execution.",
        data_sources=["Windows Event ID 5140", "Windows Event ID 5145", "Sysmon Event ID 3"],
        mitigations=["Disable SMBv1", "Restrict Administrative Share Access"],
        subtechnique_of="T1021",
    ),
    "T1021.006": AttackTechniqueMetadata(
        technique_id="T1021.006",
        name="Remote Services: Windows Remote Management",
        tactic="Lateral Movement",
        description="Adversaries may use WinRM to execute commands on remote hosts.",
        data_sources=["Windows Event ID 9143", "WinRM Operational Logs", "Sysmon Event ID 1"],
        mitigations=["Limit WinRM to authorized management jump boxes", "Enforce TLS"],
        subtechnique_of="T1021",
    ),
    "T1003.001": AttackTechniqueMetadata(
        technique_id="T1003.001",
        name="OS Credential Dumping: LSASS Memory",
        tactic="Credential Access",
        description="Adversaries may dump memory from LSASS process to extract plaintext credentials or hashes.",
        data_sources=["Process Access (Sysmon Event ID 10)", "LSASS Handle Inspections"],
        mitigations=["Enable LSA Protection (RunAsPPL)", "Enable Credential Guard"],
        subtechnique_of="T1003",
    ),
    "T1003.002": AttackTechniqueMetadata(
        technique_id="T1003.002",
        name="OS Credential Dumping: Security Account Manager",
        tactic="Credential Access",
        description="Adversaries may dump SAM registry hives to extract local account password hashes.",
        data_sources=["Registry File Access", "Command Line Execution (reg.exe save)"],
        mitigations=["Restrict administrative access to registry hives"],
        subtechnique_of="T1003",
    ),
    "T1550.002": AttackTechniqueMetadata(
        technique_id="T1550.002",
        name="Use Alternate Authentication Material: Pass the Hash",
        tactic="Defense Evasion / Credential Access",
        description="Adversaries may use stolen NTLM password hashes to authenticate without knowing plaintext password.",
        data_sources=["Windows Event ID 4624 (Logon Type 3 with NTLM)"],
        mitigations=["Disable NTLM in favor of Kerberos", "Restrict local administrator accounts"],
        subtechnique_of="T1550",
    ),
    "T1550.003": AttackTechniqueMetadata(
        technique_id="T1550.003",
        name="Use Alternate Authentication Material: Pass the Ticket",
        tactic="Defense Evasion / Credential Access",
        description="Adversaries may steal and reuse Kerberos Ticket Granting Tickets (TGT) or Service Tickets.",
        data_sources=["Windows Event ID 4768", "Windows Event ID 4769"],
        mitigations=["Purge expired Kerberos tickets", "Implement short TGT lifetimes"],
        subtechnique_of="T1550",
    ),
    "T1047": AttackTechniqueMetadata(
        technique_id="T1047",
        name="Windows Management Instrumentation",
        tactic="Execution",
        description="Adversaries may use WMI to execute malicious commands or scripts locally or remotely.",
        data_sources=["WMI-Activity Operational Log Event ID 5861", "Sysmon Event ID 1 (wmic.exe)"],
        mitigations=["Restrict WMI namespace permissions", "Audit remote WMI calls"],
    ),
    "T1059.001": AttackTechniqueMetadata(
        technique_id="T1059.001",
        name="Command and Scripting Interpreter: PowerShell",
        tactic="Execution",
        description="Adversaries may abuse PowerShell to execute encoded commands, scripts, or download cradles.",
        data_sources=["PowerShell Script Block Logging (Event ID 4104)", "Sysmon Event ID 1"],
        mitigations=["Enable Constrained Language Mode", "Enforce Script Block Logging"],
        subtechnique_of="T1059",
    ),
    "T1070.001": AttackTechniqueMetadata(
        technique_id="T1070.001",
        name="Indicator Removal: Clear Windows Event Logs",
        tactic="Defense Evasion",
        description="Adversaries may clear Windows event logs to destroy evidence of malicious activity.",
        data_sources=["Windows Security Event ID 1102", "System Event ID 104"],
        mitigations=["Forward event logs in real-time to a central SIEM"],
        subtechnique_of="T1070",
    ),
    "T1087.002": AttackTechniqueMetadata(
        technique_id="T1087.002",
        name="Account Discovery: Domain Account",
        tactic="Discovery",
        description="Adversaries may attempt to enumerate domain accounts using LDAP or Net commands.",
        data_sources=["LDAP Queries", "Process Execution (net.exe user /domain)"],
        mitigations=["Audit LDAP queries for abnormal volume"],
        subtechnique_of="T1087",
    ),
    "T1105": AttackTechniqueMetadata(
        technique_id="T1105",
        name="Ingress Tool Transfer",
        tactic="Command and Control",
        description="Adversaries may transfer tools or files from an external system into the target network.",
        data_sources=["Network Connection Logs", "File Creation Events", "Certutil / Bitsadmin execution"],
        mitigations=["Block unnecessary outbound web connections from servers"],
    ),
    "T1197": AttackTechniqueMetadata(
        technique_id="T1197",
        name="BITS Jobs",
        tactic="Defense Evasion / Persistence",
        description="Adversaries may abuse BITS jobs to background-download payloads without triggering alerts.",
        data_sources=["BITS-Client Operational Event ID 59", "Sysmon Event ID 1 (bitsadmin.exe)"],
        mitigations=["Restrict BITS job creation permissions"],
    ),
    "T1218.005": AttackTechniqueMetadata(
        technique_id="T1218.005",
        name="System Binary Proxy Execution: Mshta",
        tactic="Defense Evasion",
        description="Adversaries may abuse mshta.exe to execute malicious HTA files or inline scripts.",
        data_sources=["Sysmon Event ID 1 (mshta.exe)", "Process Command Line"],
        mitigations=["Block mshta.exe execution via Application Control / AppLocker"],
        subtechnique_of="T1218",
    ),
    "T1218.011": AttackTechniqueMetadata(
        technique_id="T1218.011",
        name="System Binary Proxy Execution: Rundll32",
        tactic="Defense Evasion",
        description="Adversaries may abuse rundll32.exe to execute malicious DLLs or exports.",
        data_sources=["Sysmon Event ID 1 (rundll32.exe)", "Process Command Line"],
        mitigations=["Monitor rundll32.exe executing unverified DLL paths"],
        subtechnique_of="T1218",
    ),
    "T1543.003": AttackTechniqueMetadata(
        technique_id="T1543.003",
        name="Create or Modify System Process: Windows Service",
        tactic="Persistence / Privilege Escalation",
        description="Adversaries may create or modify Windows services to execute commands persistently.",
        data_sources=["Windows System Event ID 7045", "Service Control Manager Audit Events"],
        mitigations=["Audit new service creation events in SIEM"],
        subtechnique_of="T1543",
    ),
    "T1558.003": AttackTechniqueMetadata(
        technique_id="T1558.003",
        name="Steal or Forge Kerberos Tickets: Kerberoasting",
        tactic="Credential Access",
        description="Adversaries may request Kerberos Service Tickets for SPNs to crack service account passwords offline.",
        data_sources=["Windows Security Event ID 4769 (Ticket Encryption Type 0x17)"],
        mitigations=["Use strong, 25+ character passwords for service accounts or gMSA"],
        subtechnique_of="T1558",
    ),
    "T1033": AttackTechniqueMetadata(
        technique_id="T1033",
        name="System Owner/User Discovery",
        tactic="Discovery",
        description="Adversaries may attempt to identify the logged-on user using commands like whoami.",
        data_sources=["Sysmon Event ID 1 (whoami.exe)"],
        mitigations=["Monitor execution of whoami by non-administrative users"],
    ),
    "T1078": AttackTechniqueMetadata(
        technique_id="T1078",
        name="Valid Accounts",
        tactic="Defense Evasion / Initial Access / Persistence / Privilege Escalation",
        description="Adversaries may obtain and abuse credentials of existing valid accounts (e.g. Impossible Travel).",
        data_sources=["Authentication Logs", "Azure AD Sign-In Logs", "UEBA Anomaly Alerts"],
        mitigations=["Enforce MFA", "Implement Geolocation-based conditional access"],
    ),
    "T1134": AttackTechniqueMetadata(
        technique_id="T1134",
        name="Access Token Manipulation",
        tactic="Defense Evasion / Privilege Escalation",
        description="Adversaries may duplicate or modify access tokens to impersonate users or escalate privileges.",
        data_sources=["Windows Security Event ID 4672", "Sysmon Event ID 10"],
        mitigations=["Restrict user privileges", "Enable LSA Protection"],
    ),
}


def get_technique_metadata(technique_id: str) -> AttackTechniqueMetadata | None:
    """Retrieve metadata for a given MITRE ATT&CK technique ID."""
    return ATTACK_CATALOG.get(technique_id)


def list_supported_techniques() -> list[str]:
    """List all supported MITRE ATT&CK technique IDs in the catalog."""
    return sorted(ATTACK_CATALOG.keys())


def get_techniques_by_tactic(tactic_substring: str) -> list[AttackTechniqueMetadata]:
    """Search techniques by matching tactic name substring."""
    query = tactic_substring.lower()
    return [
        meta
        for meta in ATTACK_CATALOG.values()
        if query in meta.tactic.lower()
    ]
