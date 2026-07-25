"""
GhostRoute — Attack Graph Builder
===================================
Constructs a unified, directed MultiDiGraph mapping tactical activities,
system entities, detections, evidence, and attribution nodes.
"""

from __future__ import annotations

import uuid
import networkx as nx
from typing import Any, Dict, List, Optional
from attack_graph.models import AttackNode, AttackEdge, AttackGraph
from telemetry.models import CanonicalTelemetry, EntityReference, TimelineEvent


class AttackGraphBuilder:
    """
    Compiles observed security activities and intelligence profiles into a unified graph.
    """

    def __init__(self) -> None:
        self.namespace = uuid.NAMESPACE_DNS

    def get_node_id(self, node_type: str, value: str) -> str:
        """Generate a stable STIX-like ID for a specific entity type and value."""
        clean_type = node_type.lower().replace(" ", "_")
        clean_val = value.strip().lower()
        node_uuid = uuid.uuid5(self.namespace, f"{clean_type}:{clean_val}")
        return f"{clean_type}--{node_uuid}"

    def build_graph(
        self,
        events: List[CanonicalTelemetry],
        detections: List[Any],
        evidence: List[Any],
        cti_pack: Optional[Any] = None
    ) -> AttackGraph:
        """Construct the AttackGraph by extracting nodes and relationships."""
        nodes_dict: Dict[str, AttackNode] = {}
        edges: List[AttackEdge] = []

        # 1. Process Observables & Event Nodes
        for ev in events:
            host_val = ev.host
            host_id = self.get_node_id("host", host_val)
            if host_id not in nodes_dict:
                nodes_dict[host_id] = AttackNode(
                    id=host_id,
                    node_type="Host",
                    name=host_val,
                    properties={"hostname": host_val}
                )

            # User account node
            user_id = None
            if ev.user:
                user_id = self.get_node_id("user", ev.user)
                if user_id not in nodes_dict:
                    nodes_dict[user_id] = AttackNode(
                        id=user_id,
                        node_type="User",
                        name=ev.user,
                        properties={"username": ev.user}
                    )
                # Link User -> Host (Authenticated)
                edges.append(
                    AttackEdge(
                        source_ref=user_id,
                        target_ref=host_id,
                        relationship_type="Authenticated",
                        properties={"timestamp": ev.timestamp}
                    )
                )

            # Process node
            proc_id = None
            if ev.process_path:
                proc_name = ev.process_name or ev.process_path.split("\\")[-1].split("/")[-1]
                proc_label = f"{proc_name}:{ev.pid}" if ev.pid is not None else proc_name
                proc_id = self.get_node_id("process", f"{host_val}:{ev.process_path}:{ev.pid or 0}")
                if proc_id not in nodes_dict:
                    nodes_dict[proc_id] = AttackNode(
                        id=proc_id,
                        node_type="Process",
                        name=proc_label,
                        properties={
                            "path": ev.process_path,
                            "pid": ev.pid,
                            "command_line": ev.command_line,
                            "host": host_val
                        }
                    )
                # Link Process -> Host (Executed)
                edges.append(
                    AttackEdge(
                        source_ref=proc_id,
                        target_ref=host_id,
                        relationship_type="Executed",
                        properties={"timestamp": ev.timestamp}
                    )
                )
                if user_id:
                    # Link User -> Process (Created)
                    edges.append(
                        AttackEdge(
                            source_ref=user_id,
                            target_ref=proc_id,
                            relationship_type="Created",
                            properties={"timestamp": ev.timestamp}
                        )
                    )

            # Parent process node
            if ev.ppid is not None and ev.parent_process_path and proc_id:
                parent_name = ev.parent_process_path.split("\\")[-1].split("/")[-1]
                parent_id = self.get_node_id("process", f"{host_val}:{ev.parent_process_path}:{ev.ppid}")
                if parent_id not in nodes_dict:
                    nodes_dict[parent_id] = AttackNode(
                        id=parent_id,
                        node_type="Process",
                        name=f"{parent_name}:{ev.ppid}",
                        properties={
                            "path": ev.parent_process_path,
                            "pid": ev.ppid,
                            "host": host_val
                        }
                    )
                # Link Parent -> Child (Spawned)
                edges.append(
                    AttackEdge(
                        source_ref=parent_id,
                        target_ref=proc_id,
                        relationship_type="Spawned",
                        properties={"timestamp": ev.timestamp}
                    )
                )

            # Network Nodes (Source / Destination IP)
            src_ip_id = None
            if ev.source_ip:
                src_ip_id = self.get_node_id("ip", ev.source_ip)
                if src_ip_id not in nodes_dict:
                    nodes_dict[src_ip_id] = AttackNode(
                        id=src_ip_id,
                        node_type="IP",
                        name=ev.source_ip,
                        properties={"ip": ev.source_ip}
                    )
                if proc_id:
                    edges.append(
                        AttackEdge(
                            source_ref=proc_id,
                            target_ref=src_ip_id,
                            relationship_type="Connected",
                            properties={"timestamp": ev.timestamp, "direction": "source"}
                        )
                    )

            dest_ip_id = None
            if ev.dest_ip:
                dest_ip_id = self.get_node_id("ip", ev.dest_ip)
                if dest_ip_id not in nodes_dict:
                    nodes_dict[dest_ip_id] = AttackNode(
                        id=dest_ip_id,
                        node_type="IP",
                        name=ev.dest_ip,
                        properties={"ip": ev.dest_ip, "port": ev.dest_port}
                    )
                if proc_id:
                    edges.append(
                        AttackEdge(
                            source_ref=proc_id,
                            target_ref=dest_ip_id,
                            relationship_type="Connected",
                            properties={"timestamp": ev.timestamp, "port": ev.dest_port}
                        )
                    )

            # Hash Node
            if ev.hash_value and proc_id:
                hash_id = self.get_node_id("hash", ev.hash_value)
                if hash_id not in nodes_dict:
                    nodes_dict[hash_id] = AttackNode(
                        id=hash_id,
                        node_type="Hash",
                        name=ev.hash_value,
                        properties={"hash": ev.hash_value}
                    )
                edges.append(
                    AttackEdge(
                        source_ref=proc_id,
                        target_ref=hash_id,
                        relationship_type="Observed",
                        properties={"timestamp": ev.timestamp}
                    )
                )

            # Extra Registry / Service / Task Attributes if present in overflow dict or attributes
            extra_dict = getattr(ev, "extra", None) or {}
            reg_val = getattr(ev, "registry_path", None) or extra_dict.get("registry_path")
            if reg_val and proc_id:
                reg_id = self.get_node_id("registry", reg_val)
                if reg_id not in nodes_dict:
                    nodes_dict[reg_id] = AttackNode(
                        id=reg_id,
                        node_type="Registry",
                        name=reg_val,
                        properties={"path": reg_val}
                    )
                edges.append(
                    AttackEdge(
                        source_ref=proc_id,
                        target_ref=reg_id,
                        relationship_type="Modified",
                        properties={"timestamp": ev.timestamp}
                    )
                )

            svc_val = getattr(ev, "service_name", None) or extra_dict.get("service_name")
            if svc_val and proc_id:
                svc_id = self.get_node_id("service", svc_val)
                if svc_id not in nodes_dict:
                    nodes_dict[svc_id] = AttackNode(
                        id=svc_id,
                        node_type="Service",
                        name=svc_val,
                        properties={"name": svc_val}
                    )
                edges.append(
                    AttackEdge(
                        source_ref=proc_id,
                        target_ref=svc_id,
                        relationship_type="Created",
                        properties={"timestamp": ev.timestamp}
                    )
                )

            task_val = getattr(ev, "scheduled_task_name", None) or extra_dict.get("scheduled_task_name")
            if task_val and proc_id:
                task_id = self.get_node_id("scheduled_task", task_val)
                if task_id not in nodes_dict:
                    nodes_dict[task_id] = AttackNode(
                        id=task_id,
                        node_type="Scheduled Task",
                        name=task_val,
                        properties={"name": task_val}
                    )
                edges.append(
                    AttackEdge(
                        source_ref=proc_id,
                        target_ref=task_id,
                        relationship_type="Created",
                        properties={"timestamp": ev.timestamp}
                    )
                )


        # 4. Integrate Detections (Sigma/Anomaly rules)
        for det in detections:
            det_id = getattr(det, "id", getattr(det, "event_id", str(uuid.uuid4())))
            det_node_id = self.get_node_id("detection", det_id)
            det_name = getattr(det, "name", getattr(det, "rule_name", "Detection Match"))
            
            if det_node_id not in nodes_dict:
                nodes_dict[det_node_id] = AttackNode(
                    id=det_node_id,
                    node_type="Detection",
                    name=det_name,
                    properties={
                        "rule_id": getattr(det, "rule_id", ""),
                        "severity": getattr(det, "severity", "medium"),
                        "techniques": list(getattr(det, "techniques", [])),
                    }
                )

            # Link detection to matching events
            trigger_id = getattr(det, "event_id", None)
            if trigger_id:
                # Find matching process or host nodes related to this event
                for ev in events:
                    if ev.id.lower() == trigger_id.lower():
                        host_id = self.get_node_id("host", ev.host)
                        edges.append(
                            AttackEdge(
                                source_ref=det_node_id,
                                target_ref=host_id,
                                relationship_type="Correlated",
                                properties={"timestamp": ev.timestamp}
                            )
                        )
                        if ev.process_path:
                            proc_id = self.get_node_id("process", f"{ev.host}:{ev.process_path}:{ev.pid or 0}")
                            edges.append(
                                AttackEdge(
                                    source_ref=det_node_id,
                                    target_ref=proc_id,
                                    relationship_type="Correlated",
                                    properties={"timestamp": ev.timestamp}
                                )
                            )

        # 5. Integrate Evidence
        for evd in evidence:
            evd_id = getattr(evd, "id", getattr(evd, "evidence_id", str(uuid.uuid4())))
            evd_node_id = self.get_node_id("evidence", evd_id)
            evd_source = getattr(evd, "telemetry_source", getattr(evd, "source", "evidence"))
            
            if evd_node_id not in nodes_dict:
                nodes_dict[evd_node_id] = AttackNode(
                    id=evd_node_id,
                    node_type="Evidence",
                    name=f"Evidence: {evd_source}",
                    properties={
                        "confidence": getattr(evd, "confidence", 50.0),
                        "techniques": list(getattr(evd, "techniques", [])),
                        "timestamp": getattr(evd, "timestamp", "")
                    }
                )

            # Link Evidence -> Telemetry Event / Detection
            canonical_ev_id = getattr(evd, "canonical_event_id", None)
            if canonical_ev_id:
                for ev in events:
                    if ev.id.lower() == canonical_ev_id.lower():
                        proc_id = self.get_node_id("process", f"{ev.host}:{ev.process_path}:{ev.pid or 0}")
                        if proc_id in nodes_dict:
                            edges.append(
                                AttackEdge(
                                    source_ref=evd_node_id,
                                    target_ref=proc_id,
                                    relationship_type="Observed",
                                    properties={"timestamp": ev.timestamp}
                                )
                            )

        # 6. Integrate Threat Intelligence Graph Nodes & Attributions (from Phase 21)
        if cti_pack:
            # We import CTI actors, campaigns, malware, techniques, and indicators
            for record in cti_pack.records.values():
                ind = record.indicator
                ind_id = self.get_node_id("indicator", ind.ioc_value)
                
                if ind_id not in nodes_dict:
                    nodes_dict[ind_id] = AttackNode(
                        id=ind_id,
                        node_type="Threat Indicator",
                        name=f"CTI Match: {ind.ioc_value}",
                        properties={
                            "ioc_type": ind.ioc_type,
                            "risk_score": ind.risk_score,
                            "confidence": ind.confidence,
                        }
                    )

                # Link observed IP / Domain / Hash to Indicator node
                obs_node_id = self.get_node_id(ind.ioc_type, ind.ioc_value)
                if obs_node_id in nodes_dict:
                    edges.append(
                        AttackEdge(
                            source_ref=obs_node_id,
                            target_ref=ind_id,
                            relationship_type="Correlated",
                            properties={}
                        )
                    )

            for actor in cti_pack.actors.values():
                act_id = actor.id
                if act_id not in nodes_dict:
                    nodes_dict[act_id] = AttackNode(
                        id=act_id,
                        node_type="Threat Actor",
                        name=actor.name,
                        properties={"aliases": actor.aliases}
                    )

            for camp in cti_pack.campaigns.values():
                camp_id = camp.id
                if camp_id not in nodes_dict:
                    nodes_dict[camp_id] = AttackNode(
                        id=camp_id,
                        node_type="Campaign",
                        name=camp.name,
                        properties={"aliases": camp.aliases}
                    )

            for mal in cti_pack.malware.values():
                mal_id = mal.id
                if mal_id not in nodes_dict:
                    nodes_dict[mal_id] = AttackNode(
                        id=mal_id,
                        node_type="Malware",
                        name=mal.name,
                        properties={"aliases": mal.aliases}
                    )

            for rel in cti_pack.relationships:
                # Add edges representing STIX SROs
                edges.append(
                    AttackEdge(
                        source_ref=rel.source_ref,
                        target_ref=rel.target_ref,
                        relationship_type="Attributed",
                        properties={"description": rel.description}
                    )
                )

        return AttackGraph(
            nodes=list(nodes_dict.values()),
            edges=edges
        )
