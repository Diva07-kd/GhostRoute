"""
GhostRoute — Route Builder
==========================
Converts Lists of CanonicalEvent or PathHop objects into AttackRoute models.
"""

from __future__ import annotations

from typing import TYPE_CHECKING
from ghostroute.reconstruction.attack_route_schema import AttackRoute, RouteHop

if TYPE_CHECKING:
    from ghostroute.schema.canonical_event import CanonicalEvent
    from ghostroute.reconstruction.schema import PathHop


class RouteBuilder:
    """
    Constructs Ground Truth or Predicted AttackRoute objects.
    """

    @staticmethod
    def from_canonical_events(
        campaign_id: str,
        events: list[CanonicalEvent],
        ground_truth_confidence: float = 1.0,
        expected_final_target: str | None = None,
        expected_privilege_level: str | None = None,
        expected_exit_node: str | None = None,
        expected_attack_outcome: str | None = None,
    ) -> AttackRoute:
        """
        Build an AttackRoute from a list of CanonicalEvent objects.
        """
        hops = []
        for e in events:
            hops.append(
                RouteHop(
                    event_id=e.event_id,
                    src_entity=e.src_entity,
                    dst_entity=e.dst_entity,
                    timestamp=e.timestamp,
                    event_type=e.event_type.value,
                    technique_label=e.technique_label,
                    rule_match_ids=list(e.extra.get("rule_match_ids") or []),
                )
            )

        return AttackRoute.build(
            campaign_id=campaign_id,
            hops=hops,
            ground_truth_confidence=ground_truth_confidence,
            expected_final_target=expected_final_target,
            expected_privilege_level=expected_privilege_level,
            expected_exit_node=expected_exit_node,
            expected_attack_outcome=expected_attack_outcome,
        )

    @staticmethod
    def from_path_hops(
        campaign_id: str,
        path_hops: list[PathHop],
        ground_truth_confidence: float = 1.0,
        expected_final_target: str | None = None,
        expected_privilege_level: str | None = None,
        expected_exit_node: str | None = None,
        expected_attack_outcome: str | None = None,
    ) -> AttackRoute:
        """
        Build an AttackRoute from a list of PathHop objects.
        """
        hops = []
        for ph in path_hops:
            hops.append(
                RouteHop(
                    event_id=ph.event_id,
                    src_entity=ph.src_entity,
                    dst_entity=ph.dst_entity,
                    timestamp=ph.timestamp,
                    event_type=ph.event_type,
                    rule_match_ids=ph.rule_match_ids,
                )
            )

        return AttackRoute.build(
            campaign_id=campaign_id,
            hops=hops,
            ground_truth_confidence=ground_truth_confidence,
            expected_final_target=expected_final_target,
            expected_privilege_level=expected_privilege_level,
            expected_exit_node=expected_exit_node,
            expected_attack_outcome=expected_attack_outcome,
        )
