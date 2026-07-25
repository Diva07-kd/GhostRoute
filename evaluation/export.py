"""
GhostRoute — Evaluation Data Exporter
=======================================
Serializes benchmark summaries and comparisons to Markdown, HTML, JSON, and CSV.
"""

from __future__ import annotations

import json
from typing import Dict, Any, List
from evaluation.models import BenchmarkResult, ComparisonResult
from evaluation.report_generator import EvaluationReportGenerator


class EvaluationExporter:
    """
    Handles report generation exports for research publications and performance dashboards.
    """

    def __init__(self) -> None:
        self.report_generator = EvaluationReportGenerator()

    def export_json(self, result: BenchmarkResult) -> str:
        """Serialize benchmark results to raw JSON."""
        return result.model_dump_json(indent=2)

    def export_markdown(
        self,
        result: BenchmarkResult,
        comparisons: List[ComparisonResult],
        scalability_data: Dict[int, Dict[str, Any]]
    ) -> str:
        """Serialize benchmark results to structured Markdown document."""
        return self.report_generator.generate_technical_report(result, comparisons, scalability_data)

    def export_csv(self, comparisons: List[ComparisonResult]) -> str:
        """Serialize side-by-side subsystem comparison data to CSV."""
        lines = [
            "Subsystem,Rule Latency (ms),ML Latency (ms),Hybrid Latency (ms),Rule Memory (MB),ML Memory (MB),Hybrid Memory (MB)"
        ]
        for c in comparisons:
            lines.append(
                f"{c.subsystem},{c.rule_engine_perf.latency_ms},{c.ml_engine_perf.latency_ms},"
                f"{c.hybrid_perf.latency_ms},{c.rule_engine_perf.memory_mb},{c.ml_engine_perf.memory_mb},"
                f"{c.hybrid_perf.memory_mb}"
            )
        return "\n".join(lines)

    def export_html(
        self,
        result: BenchmarkResult,
        comparisons: List[ComparisonResult],
        scalability_data: Dict[int, Dict[str, Any]]
    ) -> str:
        """Serialize benchmark results to formatted HTML page."""
        summary = self.export_markdown(result, comparisons, scalability_data)
        styled_body = summary.replace("\n", "<br>")
        
        return f"""
        <html>
        <head>
          <title>GhostRoute Research Evaluation: {result.dataset_name}</title>
          <style>
            body {{ font-family: sans-serif; margin: 40px; background-color: #f8f9fa; color: #343a40; }}
            h1 {{ color: #0b7285; border-bottom: 2px solid #0b7285; padding-bottom: 10px; }}
            h2 {{ color: #495057; }}
            .container {{ max-width: 1000px; margin: auto; background: white; padding: 40px; border-radius: 8px; box-shadow: 0 4px 10px rgba(0,0,0,0.08); }}
            table {{ width: 100%; border-collapse: collapse; margin-top: 20px; }}
            th, td {{ border: 1px solid #dee2e6; padding: 12px; text-align: left; }}
            th {{ background-color: #e3fafc; color: #0b7285; }}
          </style>
        </head>
        <body>
          <div class="container">
            <h1>GhostRoute Subsystem Evaluation</h1>
            <p>{styled_body}</p>
          </div>
        </body>
        </html>
        """
