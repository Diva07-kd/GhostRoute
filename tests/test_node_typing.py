"""
Tests for Node Type Inference Heuristics
"""

from ghostroute.graph.node_typing import infer_node_type


def test_lanl_node_typing():
    assert infer_node_type("U123@DOM1", "lanl") == "account"
    assert infer_node_type("U456", "lanl") == "account"
    assert infer_node_type("C101", "lanl") == "host"
    assert infer_node_type("SERVER01$", "lanl") == "host"
    assert infer_node_type("random_string", "lanl") == "unknown"


def test_general_node_typing():
    assert infer_node_type("DOMAIN\\alice", "goad") == "account"
    assert infer_node_type("bob@corp.local", "mordor") == "account"
    assert infer_node_type("DC01$", "evtx") == "host"
    assert infer_node_type("plain_name", "evtx") == "unknown"
    assert infer_node_type("", "goad") == "unknown"
