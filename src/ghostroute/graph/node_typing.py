"""
GhostRoute — Node Type Inference
================================
Best-effort metadata helper to infer whether an entity string represents an
account, a host, or an unknown entity type based on source provenance and naming conventions.
"""

from __future__ import annotations

from typing import Literal

NodeType = Literal["account", "host", "unknown"]


def infer_node_type(entity_string: str, source_type: str) -> NodeType:
    """
    Infer the node type ('account', 'host', or 'unknown') for an entity.

    Parameters
    ----------
    entity_string: Name of the entity (e.g., 'C1234', 'U12@DOM', 'alice.smith').
    source_type: Ingestion source ('lanl', 'evtx', 'mordor', 'goad').

    Returns
    -------
    NodeType string ('account', 'host', or 'unknown').
    """
    if not entity_string:
        return "unknown"

    entity_clean = entity_string.strip()

    if source_type == "lanl":
        # In LANL logs:
        # User accounts contain '@' (e.g. U123@DOM1) or start with 'U' followed by digits.
        # Computers start with 'C' followed by digits (e.g. C101).
        if "@" in entity_clean:
            return "account"
        if entity_clean.startswith("U") and entity_clean[1:].isdigit():
            return "account"
        if entity_clean.startswith("C") and entity_clean[1:].isdigit():
            return "host"
        if entity_clean.endswith("$"):
            return "host"
        return "unknown"

    # For EVTX, Mordor, and GOAD:
    # Entities ending with '$' are computer accounts / hosts.
    if entity_clean.endswith("$"):
        return "host"

    # Entities containing '.' or '\\' or IP patterns often indicate hosts/domains
    # User accounts are typically 'domain\\user' or 'user@domain' or simple username
    if "@" in entity_clean or "\\" in entity_clean:
        return "account"

    return "unknown"
