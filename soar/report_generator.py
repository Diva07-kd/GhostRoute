"""
GhostRoute — SOAR Report Generator
=====================================
Formats execution summaries, action plans, and rollback reports into markdown and text logs.
"""

from __future__ import annotations

from soar.models import PlaybookExecutionPlan, ExecutionResult, SOARReport


class SOARReportGenerator:
    """
    Compiles operational logs and approvals into standard reports.
    """

    def generate_summary(
        self,
        plan: PlaybookExecutionPlan,
        results: list[ExecutionResult],
        approvals: list[Any],
        failures: list[str],
        rollback_info: dict[str, Any]
    ) -> str:
        """Create a Markdown summary detailing the playbook execution."""
        lines = [
            f"# SOAR AUTOMATION PLAYBOOK EXECUTION SUMMARY",
            "---",
            f"**Execution Plan ID:** {plan.plan_id}",
            f"**Playbook ID:** {plan.playbook_id}",
            f"**Status:** {plan.status.upper()}",
            f"**Simulation Mode:** {'ACTIVE (DRY RUN)' if plan.simulation_mode else 'INACTIVE (REAL EXECUTION)'}",
            "",
            "## 1. Sequence of Actions Performed",
        ]

        for res in results:
            lines.append(f"* `[Task {res.task_id[:8]}]` Action ID: `{res.action_id[:8]}` | Status: **{res.status.upper()}**")
            if res.error_message:
                lines.append(f"  * **Error:** {res.error_message}")

        lines.extend([
            "",
            "## 2. Mandatory Approvals List",
        ])

        if approvals:
            for app in approvals:
                lines.append(f"* Role Required: `{app.required_role}` | Status: **{app.status.upper()}** (Approver: {app.approver})")
        else:
            lines.append("* No manual approvals required (Auto-Approved).")

        if failures:
            lines.extend([
                "",
                "## 3. Failed Tasks",
            ])
            for f in failures:
                lines.append(f"- {f}")

        if rollback_info:
            lines.extend([
                "",
                "## 4. Rollback Plan Information",
                f"* **Rollback Trigger Status:** {rollback_info.get('status', 'none')}",
                f"* **Actions Reverted:** {rollback_info.get('actions_count', 0)}"
            ])

        return "\n".join(lines)
