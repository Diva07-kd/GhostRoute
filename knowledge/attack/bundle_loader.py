"""
GhostRoute — MITRE ATT&CK STIX Bundle Loader Orchestrator
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Dict, Any, Union
import structlog

from .models import AttackBundle, AttackVersion
from .stix_loader import STIXLoader
from .stix_validator import STIXValidator
from .stix_parser import STIXParser

log = structlog.get_logger(__name__)


class ATTACKBundleLoader:
    """
    Orchestrates the verification and parsing of STIX 2.1 datasets.
    """

    def __init__(self):
        self.loader = STIXLoader()
        self.validator = STIXValidator()
        self.parser = STIXParser()

    def load_bundle(self, source: Union[str, Path, Dict[str, Any]]) -> AttackBundle:
        """
        Loads, validates, and parses the STIX bundle.
        """
        raw_data = self.loader.load_json(source)
        
        # Validate schema
        errors = self.validator.validate_bundle(raw_data)
        if errors:
            log.warn("stix_bundle_validation_warnings", warnings_count=len(errors))
            
        # Parse version matrix info
        version_str = "15.1"
        release_date = None
        for obj in raw_data.get("objects", []):
            if obj.get("type") == "x-mitre-matrix":
                version_str = obj.get("x_mitre_version", version_str)
                release_date = obj.get("modified") or obj.get("created")
                break

        # Calculate checksum
        sha256 = hashlib.sha256(json.dumps(raw_data, sort_keys=True).encode("utf-8")).hexdigest()
        
        version_info = AttackVersion(
            version=version_str,
            release_date=release_date,
            bundle_hash=sha256,
            schema_version=raw_data.get("spec_version", "2.1")
        )
        
        bundle = AttackBundle(version=version_info)
        
        # First pass: load base objects
        for obj in raw_data.get("objects", []):
            obj_type = obj.get("type")
            if obj_type == "x-mitre-tactic":
                tactic = self.parser.parse_tactic(obj)
                bundle.tactics[tactic.id] = tactic
            elif obj_type == "attack-pattern":
                tech = self.parser.parse_technique(obj)
                bundle.techniques[tech.id] = tech
            elif obj_type == "course-of-action":
                mit = self.parser.parse_mitigation(obj)
                bundle.mitigations[mit.id] = mit
            elif obj_type == "intrusion-set":
                grp = self.parser.parse_group(obj)
                bundle.groups[grp.id] = grp
            elif obj_type == "malware":
                mw = self.parser.parse_malware(obj)
                bundle.malware[mw.id] = mw
            elif obj_type == "tool":
                tl = self.parser.parse_tool(obj)
                bundle.tools[tl.id] = tl
            elif obj_type == "campaign":
                cmp = self.parser.parse_campaign(obj)
                bundle.campaigns[cmp.id] = cmp
            elif obj_type == "x-mitre-data-source":
                ds = self.parser.parse_data_source(obj)
                bundle.data_sources[ds.id] = ds
            elif obj_type == "x-mitre-data-component":
                dc = self.parser.parse_data_component(obj)
                # Map raw id to data component
                bundle.data_components[dc.id] = dc
            elif obj_type == "x-mitre-asset":
                ast = self.parser.parse_asset(obj)
                bundle.assets[ast.id] = ast
            elif obj_type == "relationship":
                rel = self.parser.parse_relationship(obj)
                bundle.relationships.append(rel)
                
        log.info(
            "parsed_stix_bundle_summary",
            tactics=len(bundle.tactics),
            techniques=len(bundle.techniques),
            mitigations=len(bundle.mitigations),
            groups=len(bundle.groups),
            malware=len(bundle.malware),
            tools=len(bundle.tools),
            relationships=len(bundle.relationships)
        )
        return bundle
