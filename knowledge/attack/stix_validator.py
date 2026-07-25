"""
GhostRoute — MITRE ATT&CK STIX Schema Validator
"""

from __future__ import annotations

from typing import Dict, Any, List


class STIXValidator:
    """
    Validates STIX 2.1 bundle formatting rules.
    """

    def validate_bundle(self, data: Dict[str, Any]) -> List[str]:
        """
        Runs validations against root bundle properties.
        """
        errors: List[str] = []
        
        if not isinstance(data, dict):
            errors.append("STIX data must be a JSON object dictionary.")
            return errors
            
        if data.get("type") != "bundle":
            errors.append(f"Root object type must be 'bundle'. Detected: '{data.get('type')}'")
            
        if not data.get("id"):
            errors.append("Bundle is missing the mandatory 'id' parameter.")
            
        if "objects" not in data or not isinstance(data["objects"], list):
            errors.append("Bundle must contain a list of 'objects'.")
            
        # Object-level checks
        for idx, obj in enumerate(data.get("objects", [])):
            if not isinstance(obj, dict):
                errors.append(f"Object at index {idx} is not a valid dictionary.")
                continue
                
            obj_id = obj.get("id")
            obj_type = obj.get("type")
            
            if not obj_id:
                errors.append(f"Object at index {idx} is missing 'id'.")
            if not obj_type:
                errors.append(f"Object at index {idx} is missing 'type'.")
                
        return errors
