"""
GhostRoute — MITRE ATT&CK STIX Bundle Downloader
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Dict, Any
import urllib.request
import structlog

log = structlog.get_logger(__name__)


class ATTACKDownloader:
    """
    Downloads and caches the official MITRE ATT&CK STIX 2.1 JSON bundle.
    """

    def __init__(self, cache_dir: Optional[Path] = None, stix_url: Optional[str] = None):
        self.cache_dir = cache_dir or Path(os.getenv("APPDATA", ".")) / "ghostroute" / "cache"
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.stix_url = stix_url or "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
        self.cache_file = self.cache_dir / "enterprise-attack.json"

    def fetch_bundle(self, force: bool = False) -> Dict[str, Any]:
        """
        Retrieves the STIX bundle from cache or downloads it from the official source.
        """
        if self.cache_file.exists() and not force:
            log.info("loading_attack_bundle_from_local_cache", path=str(self.cache_file))
            try:
                with open(self.cache_file, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception as e:
                log.warn("failed_to_load_cached_bundle_attempting_redownload", error=str(e))

        log.info("downloading_mitre_attack_stix_bundle", url=self.stix_url)
        try:
            req = urllib.request.Request(
                self.stix_url,
                headers={"User-Agent": "GhostRoute-Agent/1.0"}
            )
            with urllib.request.urlopen(req, timeout=15) as response:
                data = response.read()
                
            # Write to cache
            with open(self.cache_file, "wb") as f:
                f.write(data)
                
            log.info("downloaded_and_cached_attack_bundle", path=str(self.cache_file))
            return json.loads(data.decode("utf-8"))
            
        except Exception as e:
            log.warn("failed_downloading_mitre_attack_using_embedded_fallback", error=str(e))
            return self.get_embedded_mock_bundle()

    def get_bundle_hash(self) -> str:
        """
        Calculates SHA256 checksum of the cached bundle.
        """
        if not self.cache_file.exists():
            # Return hash of mock bundle
            mock_bytes = json.dumps(self.get_embedded_mock_bundle()).encode("utf-8")
            return hashlib.sha256(mock_bytes).hexdigest()
            
        sha256 = hashlib.sha256()
        with open(self.cache_file, "rb") as f:
            while chunk := f.read(8192):
                sha256.update(chunk)
        return sha256.hexdigest()

    def get_embedded_mock_bundle(self) -> Dict[str, Any]:
        """
        Fallback mock bundle containing core representative tactics, techniques,
        and software to enable seamless offline bootstrapping.
        """
        return {
            "type": "bundle",
            "id": "bundle--mock-mitre-attack",
            "spec_version": "2.1",
            "objects": [
                # Attack Version Metadata
                {
                    "type": "x-mitre-matrix",
                    "id": "x-mitre-matrix--mock",
                    "name": "Enterprise ATT&CK",
                    "description": "Mock Enterprise ATT&CK matrix",
                    "external_references": [
                        {
                            "source_name": "mitre-attack",
                            "external_id": "Enterprise",
                            "url": "https://attack.mitre.org"
                        }
                    ],
                    "x_mitre_version": "15.1"
                },
                # Tactics
                {
                    "type": "x-mitre-tactic",
                    "id": "x-mitre-tactic--initial-access",
                    "name": "Initial Access",
                    "description": "The adversary is trying to get into your network.",
                    "x_mitre_shortname": "initial-access",
                    "external_references": [{"source_name": "mitre-attack", "external_id": "TA0001", "url": "https://attack.mitre.org/tactics/TA0001"}]
                },
                {
                    "type": "x-mitre-tactic",
                    "id": "x-mitre-tactic--execution",
                    "name": "Execution",
                    "description": "The adversary is trying to run malicious code.",
                    "x_mitre_shortname": "execution",
                    "external_references": [{"source_name": "mitre-attack", "external_id": "TA0002", "url": "https://attack.mitre.org/tactics/TA0002"}]
                },
                {
                    "type": "x-mitre-tactic",
                    "id": "x-mitre-tactic--persistence",
                    "name": "Persistence",
                    "description": "The adversary is trying to maintain their foothold.",
                    "x_mitre_shortname": "persistence",
                    "external_references": [{"source_name": "mitre-attack", "external_id": "TA0003", "url": "https://attack.mitre.org/tactics/TA0003"}]
                },
                {
                    "type": "x-mitre-tactic",
                    "id": "x-mitre-tactic--credential-access",
                    "name": "Credential Access",
                    "description": "The adversary is trying to steal account names and passwords.",
                    "x_mitre_shortname": "credential-access",
                    "external_references": [{"source_name": "mitre-attack", "external_id": "TA0006", "url": "https://attack.mitre.org/tactics/TA0006"}]
                },
                {
                    "type": "x-mitre-tactic",
                    "id": "x-mitre-tactic--defense-evasion",
                    "name": "Defense Evasion",
                    "description": "The adversary is trying to avoid detection.",
                    "x_mitre_shortname": "defense-evasion",
                    "external_references": [{"source_name": "mitre-attack", "external_id": "TA0005", "url": "https://attack.mitre.org/tactics/TA0005"}]
                },
                {
                    "type": "x-mitre-tactic",
                    "id": "x-mitre-tactic--lateral-movement",
                    "name": "Lateral Movement",
                    "description": "The adversary is trying to move through your environment.",
                    "x_mitre_shortname": "lateral-movement",
                    "external_references": [{"source_name": "mitre-attack", "external_id": "TA0008", "url": "https://attack.mitre.org/tactics/TA0008"}]
                },
                # Techniques
                {
                    "type": "attack-pattern",
                    "id": "attack-pattern--phishing",
                    "name": "Phishing",
                    "description": "Adversaries may send phishing emails to gain access.",
                    "x_mitre_platforms": ["Windows", "macOS", "Linux"],
                    "x_mitre_permissions_required": ["User"],
                    "external_references": [
                        {"source_name": "mitre-attack", "external_id": "T1566", "url": "https://attack.mitre.org/techniques/T1566"}
                    ]
                },
                {
                    "type": "attack-pattern",
                    "id": "attack-pattern--spearphishing",
                    "name": "Phishing: Spearphishing Attachment",
                    "description": "Adversaries may send spearphishing emails with attachments to gain access.",
                    "x_mitre_platforms": ["Windows", "macOS", "Linux"],
                    "x_mitre_permissions_required": ["User"],
                    "x_mitre_detection": "Monitor file creation events for email client processes.",
                    "x_mitre_is_subtechnique": True,
                    "external_references": [
                        {"source_name": "mitre-attack", "external_id": "T1566.001", "url": "https://attack.mitre.org/techniques/T1566/001"}
                    ],
                    "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "initial-access"}]
                },
                {
                    "type": "attack-pattern",
                    "id": "attack-pattern--powershell",
                    "name": "Command and Scripting Interpreter: PowerShell",
                    "description": "Adversaries may use PowerShell to execute commands.",
                    "x_mitre_platforms": ["Windows"],
                    "x_mitre_permissions_required": ["User", "Administrator"],
                    "x_mitre_detection": "Monitor process creation of powershell.exe.",
                    "external_references": [
                        {"source_name": "mitre-attack", "external_id": "T1059.001", "url": "https://attack.mitre.org/techniques/T1059/001"}
                    ],
                    "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}]
                },
                {
                    "type": "attack-pattern",
                    "id": "attack-pattern--lsass-dump",
                    "name": "OS Credential Dumping: LSASS Memory",
                    "description": "Adversaries may dump memory from lsass.exe to steal credentials.",
                    "x_mitre_platforms": ["Windows"],
                    "x_mitre_permissions_required": ["SYSTEM", "Administrator"],
                    "x_mitre_detection": "Monitor handle access rights to lsass.exe.",
                    "external_references": [
                        {"source_name": "mitre-attack", "external_id": "T1003.001", "url": "https://attack.mitre.org/techniques/T1003/001"}
                    ],
                    "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "credential-access"}]
                },
                # Mitigations
                {
                    "type": "course-of-action",
                    "id": "course-of-action--antivirus",
                    "name": "Antivirus/Antimalware",
                    "description": "Use signatures and heuristics to detect and block malicious payloads.",
                    "external_references": [{"source_name": "mitre-attack", "external_id": "M1049", "url": "https://attack.mitre.org/mitigations/M1049"}]
                },
                # Threat Groups
                {
                    "type": "intrusion-set",
                    "id": "intrusion-set--apt29",
                    "name": "APT29",
                    "description": "APT29 is a Russian threat group that has operated since at least 2008.",
                    "aliases": ["Cozy Bear", "Nobelium"],
                    "external_references": [{"source_name": "mitre-attack", "external_id": "G0016", "url": "https://attack.mitre.org/groups/G0016"}]
                },
                # Software (Malware & Tools)
                {
                    "type": "malware",
                    "id": "malware--mimikatz",
                    "name": "Mimikatz",
                    "description": "Mimikatz is an open-source credential extraction tool.",
                    "x_mitre_platforms": ["Windows"],
                    "aliases": ["mimikatz"],
                    "external_references": [{"source_name": "mitre-attack", "external_id": "S0002", "url": "https://attack.mitre.org/software/S0002"}]
                },
                {
                    "type": "tool",
                    "id": "tool--sdelete",
                    "name": "SDelete",
                    "description": "SDelete is an Active Directory Sysinternals utility that deletes files securely.",
                    "x_mitre_platforms": ["Windows"],
                    "aliases": ["sdelete"],
                    "external_references": [{"source_name": "mitre-attack", "external_id": "S0195", "url": "https://attack.mitre.org/software/S0195"}]
                },
                # Campaigns
                {
                    "type": "campaign",
                    "id": "campaign--solarwinds",
                    "name": "SolarWinds Compromise",
                    "description": "Adversary campaign targeting SolarWinds supply chain.",
                    "aliases": ["UNC2527"],
                    "external_references": [{"source_name": "mitre-attack", "external_id": "C0024", "url": "https://attack.mitre.org/campaigns/C0024"}]
                },
                # Data Sources & Components
                {
                    "type": "x-mitre-data-source",
                    "id": "x-mitre-data-source--process",
                    "name": "Process",
                    "description": "Information collected regarding processes.",
                    "external_references": [{"source_name": "mitre-attack", "external_id": "DS0009"}]
                },
                {
                    "type": "x-mitre-data-component",
                    "id": "x-mitre-data-component--process-creation",
                    "name": "Process Creation",
                    "description": "Information regarding the creation of a new process.",
                    "x_mitre_data_source_ref": "x-mitre-data-source--process"
                },
                # Assets
                {
                    "type": "x-mitre-asset",
                    "id": "x-mitre-asset--active-directory",
                    "name": "Active Directory",
                    "description": "Microsoft Active Directory databases and authentication systems.",
                    "x_mitre_platforms": ["Windows"],
                    "external_references": [{"source_name": "mitre-attack", "external_id": "A0001"}]
                },
                # Relationships
                {
                    "type": "relationship",
                    "id": "relationship--apt29-uses-powershell",
                    "relationship_type": "uses",
                    "source_ref": "intrusion-set--apt29",
                    "target_ref": "attack-pattern--powershell",
                    "description": "APT29 uses PowerShell to run shell payloads."
                },
                {
                    "type": "relationship",
                    "id": "relationship--mimikatz-uses-lsass",
                    "relationship_type": "uses",
                    "source_ref": "malware--mimikatz",
                    "target_ref": "attack-pattern--lsass-dump",
                    "description": "Mimikatz accesses lsass.exe to dump passwords."
                },
                {
                    "type": "relationship",
                    "id": "relationship--mitigation-blocks-spearphishing",
                    "relationship_type": "mitigates",
                    "source_ref": "course-of-action--antivirus",
                    "target_ref": "attack-pattern--spearphishing",
                    "description": "Antivirus scanning blocks spearphishing attachment execution."
                }
            ]
        }
