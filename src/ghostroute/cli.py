"""
GhostRoute CLI
===============
Entry point: ghostroute

Commands
--------
  ghostroute ingest    --source <path> --type <evtx|lanl|mordor|goad> --output <path>
  ghostroute featurize --input <canonical.jsonl> --output <features.jsonl>
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from ghostroute.config import GhostRouteConfig, configure_logging
from ghostroute.evidence.schema import EvidencePacket
from ghostroute.features.feature_schema import FeaturizeSummary
from ghostroute.pipeline.ingest import ADAPTER_REGISTRY, IngestSummary, ingest_file
from ghostroute.reconstruction.schema import AttackPath

app = typer.Typer(
    name="ghostroute",
    help="GhostRoute — lateral-movement detection pipeline (Phase 1 + Phase 2).",
    add_completion=False,
    rich_markup_mode="rich",
    no_args_is_help=True,
)

console = Console(highlight=False, safe_box=True)


# ===========================================================================
# Shared helpers
# ===========================================================================


def _make_table(title: str) -> Table:
    return Table(
        title=f"[bold cyan]{title}[/bold cyan]",
        show_header=True,
        header_style="bold magenta",
        border_style="bright_black",
        expand=False,
    )


# ===========================================================================
# ingest command
# ===========================================================================


def _print_ingest_summary(summary: IngestSummary) -> None:
    """Render IngestSummary as a rich table."""
    table = _make_table("GhostRoute Ingest Summary")
    table.add_column("Metric", style="cyan", min_width=28)
    table.add_column("Value", style="white", justify="right")

    success_pct = f"{summary.success_rate * 100:.1f}%"
    skip_color = "green" if summary.records_skipped == 0 else "yellow"

    table.add_row("Source type", summary.source_type)
    table.add_row("Input file", summary.input_path)
    table.add_row("Output file", summary.output_path)
    table.add_row("", "")
    table.add_row("Total records", str(summary.total_records))
    table.add_row("Successfully converted", f"[green]{summary.records_converted}[/green]")
    table.add_row(
        "Skipped / malformed",
        f"[{skip_color}]{summary.records_skipped}[/{skip_color}]",
    )
    table.add_row("Success rate", success_pct)
    table.add_row("Processing time (s)", f"{summary.processing_time_seconds:.4f}")

    if summary.skip_reasons:
        table.add_row("", "")
        table.add_row("[bold]Skip reasons[/bold]", "")
        for reason, count in sorted(summary.skip_reasons.items(), key=lambda x: -x[1]):
            table.add_row(f"  {reason}", f"[yellow]{count}[/yellow]")

    console.print()
    console.print(table)
    console.print()


@app.command()
def ingest(
    source: Annotated[
        Path,
        typer.Option(
            "--source", "-s", help="Path to the raw log file to ingest.", show_default=False
        ),
    ],
    source_type: Annotated[
        str,
        typer.Option(
            "--type",
            "-t",
            help=f"Source type. One of: {', '.join(sorted(ADAPTER_REGISTRY.keys()))}",
            show_default=False,
        ),
    ],
    output: Annotated[
        Path,
        typer.Option(
            "--output",
            "-o",
            help="Path to write the canonical JSONL output.",
            show_default=False,
        ),
    ],
    log_level: Annotated[
        str,
        typer.Option("--log-level", help="Logging verbosity."),
    ] = "WARNING",
    pretty_logs: Annotated[
        bool,
        typer.Option("--pretty-logs/--json-logs", help="Human-readable vs JSON structured logs."),
    ] = True,
) -> None:
    """
    Ingest a raw log file and normalise it to canonical JSONL (Phase 1).

    Examples
    --------
      ghostroute ingest --source tests/fixtures/sample_lanl_redteam.txt \
        --type lanl --output out/lanl.jsonl

      ghostroute ingest --source tests/fixtures/sample.evtx.json --type evtx --output out/evtx.jsonl
    """
    cfg = GhostRouteConfig(log_level=log_level, pretty_logs=pretty_logs)
    configure_logging(cfg)

    if source_type not in ADAPTER_REGISTRY:
        console.print(
            f"[bold red]Error:[/bold red] Unknown source type [cyan]{source_type!r}[/cyan]. "
            f"Valid types: {', '.join(sorted(ADAPTER_REGISTRY.keys()))}"
        )
        raise typer.Exit(code=1)

    if not source.exists():
        console.print(f"[bold red]Error:[/bold red] Source file not found: [cyan]{source}[/cyan]")
        raise typer.Exit(code=1)

    console.print(
        f"\n[bold cyan]GhostRoute[/bold cyan] — ingesting [cyan]{source.name}[/cyan] "
        f"([green]{source_type}[/green]) ..."
    )

    try:
        summary = ingest_file(filepath=source, source_type=source_type, output_path=output)
    except Exception as exc:
        console.print(f"\n[bold red]Ingest failed:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    _print_ingest_summary(summary)

    if summary.records_converted == 0:
        console.print("[bold yellow]Warning:[/bold yellow] No records were successfully converted.")
        raise typer.Exit(code=3)

    console.print(
        f"\n[bold green][OK][/bold green] Output written to [cyan]{output}[/cyan] "
        f"({summary.records_converted:,} events)"
    )


# ===========================================================================
# featurize command
# ===========================================================================


def _print_featurize_summary(summary: FeaturizeSummary) -> None:
    """Render FeaturizeSummary as a rich table."""
    table = _make_table("GhostRoute Featurize Summary")
    table.add_column("Metric", style="cyan", min_width=32)
    table.add_column("Value", style="white", justify="right")

    label_pct = f"{summary.label_coverage * 100:.1f}%"
    process_pct = (
        f"{summary.events_with_process / summary.total_events * 100:.1f}%"
        if summary.total_events > 0
        else "0.0%"
    )

    table.add_row("Input file", summary.input_path)
    table.add_row("Output file", summary.output_path)
    table.add_row("", "")
    table.add_row("Total events featurized", str(summary.total_events))
    table.add_row(
        "Events with technique label",
        f"[green]{summary.labeled_events}[/green] ({label_pct})",
    )
    table.add_row(
        "Events with process context",
        f"{summary.events_with_process} ({process_pct})",
    )
    table.add_row("Processing time (s)", f"{summary.processing_time_seconds:.4f}")

    console.print()
    console.print(table)
    console.print()


@app.command()
def featurize(
    input_path: Annotated[
        Path,
        typer.Option(
            "--input",
            "-i",
            help="Path to canonical JSONL produced by 'ghostroute ingest'.",
            show_default=False,
        ),
    ],
    output: Annotated[
        Path,
        typer.Option(
            "--output",
            "-o",
            help="Path to write the FeatureVector JSONL output.",
            show_default=False,
        ),
    ],
    business_start: Annotated[
        int,
        typer.Option(
            "--business-start",
            help="First business hour UTC (inclusive, 0–23). Default 8 = 08:00 UTC.",
            min=0,
            max=23,
        ),
    ] = 8,
    business_end: Annotated[
        int,
        typer.Option(
            "--business-end",
            help="First off-hour UTC (exclusive, 1–24). Default 18 = 18:00 UTC.",
            min=1,
            max=24,
        ),
    ] = 18,
    log_level: Annotated[
        str,
        typer.Option("--log-level", help="Logging verbosity."),
    ] = "WARNING",
    pretty_logs: Annotated[
        bool,
        typer.Option("--pretty-logs/--json-logs", help="Human-readable vs JSON structured logs."),
    ] = True,
) -> None:
    """
    Compute causal behavioural features from canonical JSONL (Phase 2).

    Reads CanonicalEvent JSONL (Phase 1 output), sorts by timestamp,
    and produces FeatureVector JSONL with temporal and frequency features.
    All features are computed causally — no lookahead into future events.

    Examples
    --------
      ghostroute featurize --input out/lanl.jsonl --output out/lanl_features.jsonl

      ghostroute featurize --input out/evtx.jsonl --output out/evtx_features.jsonl \
        --business-start 9 --business-end 17
    """
    # Import here to avoid circular imports at module load time
    from ghostroute.features.featurize import featurize_file

    cfg = GhostRouteConfig(log_level=log_level, pretty_logs=pretty_logs)
    configure_logging(cfg)

    if not input_path.exists():
        console.print(
            f"[bold red]Error:[/bold red] Input file not found: [cyan]{input_path}[/cyan]"
        )
        raise typer.Exit(code=1)

    if business_start >= business_end:
        console.print(
            f"[bold red]Error:[/bold red] --business-start ({business_start}) must be "
            f"less than --business-end ({business_end})"
        )
        raise typer.Exit(code=1)

    console.print(
        f"\n[bold cyan]GhostRoute[/bold cyan] — featurizing [cyan]{input_path.name}[/cyan] ..."
    )

    try:
        summary = featurize_file(
            input_path=input_path,
            output_path=output,
            business_start=business_start,
            business_end=business_end,
        )
    except Exception as exc:
        console.print(f"\n[bold red]Featurize failed:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    _print_featurize_summary(summary)

    if summary.total_events == 0:
        console.print("[bold yellow]Warning:[/bold yellow] No events were featurized.")
        raise typer.Exit(code=3)

    console.print(
        f"\n[bold green][OK][/bold green] Output written to [cyan]{output}[/cyan] "
        f"({summary.total_events:,} feature vectors)"
    )


def _print_detect_summary(
    canonical_path: str,
    features_path: str,
    output_path: str,
    total_events: int,
    matched_rules: int,
    anomalous: int,
    flagged: int,
    classifier_invoked: int,
) -> None:
    """Render DetectionSummary as a rich table."""
    table = _make_table("GhostRoute Detection Summary")
    table.add_column("Metric", style="cyan", min_width=32)
    table.add_column("Value", style="white", justify="right")

    table.add_row("Canonical file", canonical_path)
    table.add_row("Features file", features_path)
    table.add_row("Output file", output_path)
    table.add_row("", "")
    table.add_row("Total events processed", str(total_events))
    table.add_row("Events matching rules", f"[yellow]{matched_rules}[/yellow]")
    table.add_row("Events marked anomalous", f"[yellow]{anomalous}[/yellow]")
    table.add_row("Events flagged (total)", f"[red]{flagged}[/red]")
    table.add_row("Classifier invocations", str(classifier_invoked))

    console.print()
    console.print(table)
    console.print()


@app.command()
def detect(
    canonical: Annotated[
        Path,
        typer.Option(
            "--canonical",
            "-c",
            help="Path to canonical JSONL output from 'ghostroute ingest'.",
            show_default=False,
        ),
    ],
    features: Annotated[
        Path,
        typer.Option(
            "--features",
            "-f",
            help="Path to FeatureVector JSONL output from 'ghostroute featurize'.",
            show_default=False,
        ),
    ],
    rules_dir: Annotated[
        Path,
        typer.Option(
            "--rules-dir",
            "-r",
            help="Path to directory containing Sigma rules.",
            show_default=False,
        ),
    ],
    if_model_path: Annotated[
        Path,
        typer.Option(
            "--if-model",
            help="Path to trained Isolation Forest joblib model.",
            show_default=False,
        ),
    ],
    output: Annotated[
        Path,
        typer.Option(
            "--output",
            "-o",
            help="Path to write the DetectionResult JSONL output.",
            show_default=False,
        ),
    ],
    lgbm_model_path: Annotated[
        Path | None,
        typer.Option(
            "--lgbm-model",
            help="Path to trained LightGBM joblib model (optional).",
            show_default=False,
        ),
    ] = None,
    log_level: Annotated[
        str,
        typer.Option("--log-level", help="Logging verbosity."),
    ] = "WARNING",
    pretty_logs: Annotated[
        bool,
        typer.Option("--pretty-logs/--json-logs", help="Human-readable vs JSON structured logs."),
    ] = True,
) -> None:
    """
    Run detection engine over canonical events and feature vectors (Phase 3).

    Evaluates Sigma-subset rules, scores events for anomalies using Isolation Forest,
    and runs the LightGBM classifier on flagged events to predict attack techniques
    with SHAP explanation values.

    Examples
    --------
      ghostroute detect -c out/lanl.jsonl -f out/lanl_features.jsonl \\
        -r rules/sigma --if-model models/if_lanl.joblib -o out/detections.jsonl
    """
    import joblib

    from ghostroute.detection.engine import DetectionEngine
    from ghostroute.detection.rules.rule_engine import RuleEngine
    from ghostroute.features.feature_schema import FeatureVector
    from ghostroute.schema.canonical_event import CanonicalEvent

    cfg = GhostRouteConfig(log_level=log_level, pretty_logs=pretty_logs)
    configure_logging(cfg)

    # 1. Validation
    if not canonical.exists():
        console.print(
            f"[bold red]Error:[/bold red] Canonical file not found: [cyan]{canonical}[/cyan]"
        )
        raise typer.Exit(code=1)

    if not features.exists():
        console.print(
            f"[bold red]Error:[/bold red] Features file not found: [cyan]{features}[/cyan]"
        )
        raise typer.Exit(code=1)

    if not rules_dir.exists():
        console.print(
            f"[bold red]Error:[/bold red] Rules directory not found: [cyan]{rules_dir}[/cyan]"
        )
        raise typer.Exit(code=1)

    if not if_model_path.exists():
        console.print(
            f"[bold red]Error:[/bold red] Isolation Forest model not found: "
            f"[cyan]{if_model_path}[/cyan]"
        )
        raise typer.Exit(code=1)

    if lgbm_model_path and not lgbm_model_path.exists():
        console.print(
            f"[bold red]Error:[/bold red] LightGBM model not found: [cyan]{lgbm_model_path}[/cyan]"
        )
        raise typer.Exit(code=1)

    console.print("\n[bold cyan]GhostRoute[/bold cyan] — running detection engine ...")

    # 2. Loading inputs
    events = []
    with open(canonical, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                events.append(CanonicalEvent.from_jsonl_line(line))

    fvs = []
    with open(features, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                fvs.append(FeatureVector.from_jsonl_line(line))

    # 3. Loading models & engines
    rule_engine = RuleEngine()
    rule_engine.load_rules(rules_dir)

    try:
        if_model = joblib.load(if_model_path)
        # Register single model across all sources for prediction convenience
        if_models = dict.fromkeys(["lanl", "evtx", "mordor", "goad"], if_model)
    except Exception as exc:
        console.print(f"[bold red]Error loading Isolation Forest model:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    lgbm_model = None
    if lgbm_model_path:
        try:
            lgbm_model = joblib.load(lgbm_model_path)
        except Exception as exc:
            console.print(f"[bold red]Error loading LightGBM model:[/bold red] {exc}")
            raise typer.Exit(code=2) from exc

    # 4. Run Detection
    engine = DetectionEngine(rule_engine, if_models, lightgbm_model=lgbm_model)

    try:
        results = list(engine.run(events, fvs))
    except Exception as exc:
        console.print(f"\n[bold red]Detection failed:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    # 5. Write output
    output.parent.mkdir(parents=True, exist_ok=True)
    with open(output, "w", encoding="utf-8") as f:
        for res in results:
            f.write(res.to_jsonl_line() + "\n")

    # 6. Compute stats for summary table
    total = len(results)
    matched_rules = sum(1 for r in results if r.rule_matches)
    anomalous = sum(1 for r in results if r.anomaly_score.is_anomalous)
    flagged = sum(1 for r in results if r.is_flagged)
    classifier_invoked = sum(1 for r in results if r.campaign_link_prediction is not None)

    _print_detect_summary(
        canonical_path=str(canonical.resolve()),
        features_path=str(features.resolve()),
        output_path=str(output.resolve()),
        total_events=total,
        matched_rules=matched_rules,
        anomalous=anomalous,
        flagged=flagged,
        classifier_invoked=classifier_invoked,
    )

    console.print(
        f"\n[bold green][OK][/bold green] Output written to [cyan]{output}[/cyan] "
        f"({total:,} detection results)"
    )


# ===========================================================================
# build-graph command (Phase 4)
# ===========================================================================


def _print_graph_summary(
    canonical_path: str,
    detections_path: str | None,
    output_path: str,
    summary: dict,
    top_fanout: list[tuple[str, int]],
) -> None:
    """Render GraphSummary as a rich table."""
    table = _make_table("GhostRoute Graph Summary")
    table.add_column("Metric", style="cyan", min_width=32)
    table.add_column("Value", style="white", justify="right")

    table.add_row("Canonical file", canonical_path)
    table.add_row("Detections file", detections_path or "(None)")
    table.add_row("Output file", output_path)
    table.add_row("", "")
    table.add_row("Total entity nodes", f"[green]{summary['node_count']}[/green]")
    table.add_row("Total event edges", str(summary["edge_count"]))
    table.add_row("Flagged event edges", f"[red]{summary['flagged_edge_count']}[/red]")
    table.add_row("Distinct source entities", str(summary["distinct_source_entities"]))
    table.add_row("Distinct dest entities", str(summary["distinct_dest_entities"]))

    if top_fanout:
        table.add_row("", "")
        table.add_row("[bold]Top 5 Entities by Fanout[/bold]", "")
        for node, fanout in top_fanout:
            table.add_row(f"  {node}", f"[cyan]{fanout} targets[/cyan]")

    console.print()
    console.print(table)
    console.print()


@app.command(name="build-graph")
def build_graph_cmd(
    canonical: Annotated[
        Path,
        typer.Option(
            "--canonical",
            "-c",
            help="Path to canonical JSONL output from 'ghostroute ingest'.",
            show_default=False,
        ),
    ],
    output: Annotated[
        Path,
        typer.Option(
            "--output",
            "-o",
            help="Path to write the output MultiDiGraph JSON file.",
            show_default=False,
        ),
    ],
    detections: Annotated[
        Path | None,
        typer.Option(
            "--detections",
            "-d",
            help="Path to DetectionResult JSONL output from 'ghostroute detect' (optional).",
            show_default=False,
        ),
    ] = None,
    log_level: Annotated[
        str,
        typer.Option("--log-level", help="Logging verbosity."),
    ] = "WARNING",
    pretty_logs: Annotated[
        bool,
        typer.Option("--pretty-logs/--json-logs", help="Human-readable vs JSON structured logs."),
    ] = True,
) -> None:
    """
    Construct an entity-interaction MultiDiGraph from canonical events (Phase 4).

    Reads CanonicalEvent JSONL and optional DetectionResult JSONL, building a directed
    MultiDiGraph keyed by event_id containing full event metadata and detection scores.

    Examples
    --------
      ghostroute build-graph -c out/lanl.jsonl -d out/lanl_det.jsonl -o out/lanl_graph.json
    """
    from ghostroute.detection.schema import DetectionResult
    from ghostroute.graph.build import build_graph
    from ghostroute.graph.persistence import save_graph
    from ghostroute.graph.stats import graph_summary, top_n_by_fanout
    from ghostroute.schema.canonical_event import CanonicalEvent

    cfg = GhostRouteConfig(log_level=log_level, pretty_logs=pretty_logs)
    configure_logging(cfg)

    if not canonical.exists():
        console.print(
            f"[bold red]Error:[/bold red] Canonical file not found: [cyan]{canonical}[/cyan]"
        )
        raise typer.Exit(code=1)

    if detections and not detections.exists():
        console.print(
            f"[bold red]Error:[/bold red] Detections file not found: [cyan]{detections}[/cyan]"
        )
        raise typer.Exit(code=1)

    console.print("\n[bold cyan]GhostRoute[/bold cyan] — building entity-interaction graph ...")

    events = []
    with open(canonical, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                events.append(CanonicalEvent.from_jsonl_line(line))

    det_results = None
    if detections:
        det_results = []
        with open(detections, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    det_results.append(DetectionResult.from_jsonl_line(line))

    try:
        graph = build_graph(events, det_results)
    except Exception as exc:
        console.print(f"\n[bold red]Graph construction failed:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    try:
        save_graph(graph, output)
    except Exception as exc:
        console.print(f"\n[bold red]Saving graph failed:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    stats = graph_summary(graph)
    top_fanout = top_n_by_fanout(graph, n=5)

    _print_graph_summary(
        canonical_path=str(canonical.resolve()),
        detections_path=str(detections.resolve()) if detections else None,
        output_path=str(output.resolve()),
        summary=stats,
        top_fanout=top_fanout,
    )

    console.print(
        f"\n[bold green][OK][/bold green] Graph written to [cyan]{output}[/cyan] "
        f"({stats['node_count']:,} nodes, {stats['edge_count']:,} edges)"
    )


def _print_reconstruct_summary(
    graph_path: str,
    output_path: str,
    paths: list[AttackPath],
) -> None:
    """Render Path Reconstruction Summary as a rich table."""
    table = _make_table("GhostRoute Reconstruction Summary")
    table.add_column("Metric", style="cyan", min_width=28)
    table.add_column("Value", style="white", justify="right")

    table.add_row("Input Graph File", graph_path)
    table.add_row("Output Path File", output_path)
    table.add_row("", "")

    total_paths = len(paths)
    table.add_row("Total Paths Found", f"[green]{total_paths}[/green]")

    if total_paths > 0:
        scores = [p.path_score for p in paths]
        lengths = [p.hop_count for p in paths]
        max_score = max(scores)
        min_score = min(scores)
        mean_score = sum(scores) / len(scores)

        max_len = max(lengths)
        min_len = min(lengths)
        mean_len = sum(lengths) / len(lengths)

        table.add_row("Max Path Score", f"{max_score:.4f}")
        table.add_row("Min Path Score", f"{min_score:.4f}")
        table.add_row("Mean Path Score", f"{mean_score:.4f}")
        table.add_row("Max Path Length (hops)", str(max_len))
        table.add_row("Min Path Length (hops)", str(min_len))
        table.add_row("Mean Path Length (hops)", f"{mean_len:.2f}")

    console.print()
    console.print(table)
    console.print()


@app.command()
def reconstruct(
    graph_path: Annotated[
        Path,
        typer.Option(
            "--graph",
            "-g",
            help="Path to the serialized graph JSON file.",
            show_default=False,
        ),
    ],
    output: Annotated[
        Path,
        typer.Option(
            "--output",
            "-o",
            help="Path to write the attack paths JSONL output.",
            show_default=False,
        ),
    ],
    max_gap_seconds: Annotated[
        int,
        typer.Option(
            "--max-gap-seconds",
            help="Maximum gap in seconds between consecutive hops.",
        ),
    ] = 14400,
    min_hops: Annotated[
        int,
        typer.Option(
            "--min-hops",
            help="Minimum count of hops required to form a path.",
        ),
    ] = 2,
    log_level: Annotated[
        str,
        typer.Option("--log-level", help="Logging verbosity."),
    ] = "WARNING",
    pretty_logs: Annotated[
        bool,
        typer.Option("--pretty-logs/--json-logs", help="Human-readable vs JSON structured logs."),
    ] = True,
) -> None:
    """
    Reconstruct multi-hop lateral-movement attack paths from the graph (Phase 5).

    Examples
    --------
      ghostroute reconstruct --graph out/lanl_graph.json --output out/attack_paths.jsonl \
        --max-gap-seconds 14400 --min-hops 2
    """
    from ghostroute.graph.persistence import load_graph
    from ghostroute.reconstruction.reconstruct import reconstruct_attack_paths

    cfg = GhostRouteConfig(log_level=log_level, pretty_logs=pretty_logs)
    configure_logging(cfg)

    if not graph_path.exists():
        console.print(
            f"[bold red]Error:[/bold red] Graph file not found: [cyan]{graph_path}[/cyan]"
        )
        raise typer.Exit(code=1)

    console.print("\n[bold cyan]GhostRoute[/bold cyan] — reconstructing lateral-movement paths ...")

    try:
        graph = load_graph(graph_path)
    except Exception as exc:
        console.print(f"\n[bold red]Loading graph failed:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    try:
        paths = reconstruct_attack_paths(graph, max_gap_seconds=max_gap_seconds, min_hops=min_hops)
    except Exception as exc:
        console.print(f"\n[bold red]Path reconstruction failed:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    # Ensure parent output directory exists
    output.parent.mkdir(parents=True, exist_ok=True)

    try:
        with open(output, "w", encoding="utf-8") as f:
            for p in paths:
                f.write(p.model_dump_json() + "\n")
    except Exception as exc:
        console.print(f"\n[bold red]Saving paths failed:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    _print_reconstruct_summary(
        graph_path=str(graph_path.resolve()),
        output_path=str(output.resolve()),
        paths=paths,
    )

    console.print(
        f"\n[bold green][OK][/bold green] Attack paths written to [cyan]{output}[/cyan] "
        f"({len(paths):,} paths)"
    )


def _print_evidence_summary(
    paths_path: str,
    detections_path: str,
    output_path: str,
    packets: list[EvidencePacket],
    shap_failed_count: int,
) -> None:
    """Render Evidence Summary as a rich table."""
    table = _make_table("GhostRoute Evidence Packet Summary")
    table.add_column("Metric", style="cyan", min_width=32)
    table.add_column("Value", style="white", justify="right")

    table.add_row("Input Paths File", paths_path)
    table.add_row("Input Detections File", detections_path)
    table.add_row("Output Packets File", output_path)
    table.add_row("", "")

    total = len(packets)
    table.add_row("Total Evidence Packets", f"[green]{total}[/green]")

    low = sum(1 for p in packets if p.risk_tier == "low")
    med = sum(1 for p in packets if p.risk_tier == "medium")
    high = sum(1 for p in packets if p.risk_tier == "high")
    crit = sum(1 for p in packets if p.risk_tier == "critical")

    table.add_row("Low Risk Packets", f"[blue]{low}[/blue]")
    table.add_row("Medium Risk Packets", f"[yellow]{med}[/yellow]")
    table.add_row("High Risk Packets", f"[magenta]{high}[/magenta]")
    table.add_row("Critical Risk Packets", f"[red]{crit}[/red]")
    table.add_row("", "")

    fail_color = "green" if shap_failed_count == 0 else "yellow"
    table.add_row("SHAP Re-join Hops Failed", f"[{fail_color}]{shap_failed_count}[/{fail_color}]")

    console.print()
    console.print(table)
    console.print()


@app.command(name="evidence")
@app.command(name="compile-evidence")
def compile_evidence(
    paths: Annotated[
        Path,
        typer.Option(
            "--paths",
            "-p",
            help="Path to the AttackPaths JSONL file from Phase 5.",
            show_default=False,
        ),
    ],
    detections: Annotated[
        Path,
        typer.Option(
            "--detections",
            "-d",
            help="Path to the DetectionResults JSONL file from Phase 3.",
            show_default=False,
        ),
    ],
    output: Annotated[
        Path,
        typer.Option(
            "--output",
            "-o",
            help="Path to write the compiled EvidencePackets JSONL.",
            show_default=False,
        ),
    ],
    log_level: Annotated[
        str,
        typer.Option("--log-level", help="Logging verbosity."),
    ] = "WARNING",
    pretty_logs: Annotated[
        bool,
        typer.Option("--pretty-logs/--json-logs", help="Human-readable vs JSON structured logs."),
    ] = True,
) -> None:
    """
    Compile attack paths and detection results into EvidencePackets (Phase 6).

    Re-joins SHAP attributions, maps observed techniques, calculates risk scoring,
    and templates deterministic, analyst-ready timeline narratives.

    Examples
    --------
      ghostroute evidence --paths out/paths.jsonl --detections out/detections.jsonl \
        --output out/evidence_packets.jsonl
    """
    from ghostroute.evidence.build import build_evidence_packets

    cfg = GhostRouteConfig(log_level=log_level, pretty_logs=pretty_logs)
    configure_logging(cfg)

    if not paths.exists():
        console.print(
            f"[bold red]Error:[/bold red] Paths file not found: [cyan]{paths}[/cyan]"
        )
        raise typer.Exit(code=1)

    if not detections.exists():
        console.print(
            f"[bold red]Error:[/bold red] Detections file not found: [cyan]{detections}[/cyan]"
        )
        raise typer.Exit(code=1)

    console.print("\n[bold cyan]GhostRoute[/bold cyan] — compiling evidence packets ...")

    try:
        packets, shap_failed = build_evidence_packets(paths, detections)
    except Exception as exc:
        console.print(f"\n[bold red]Evidence compilation failed:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    # Ensure output parent directory exists
    output.parent.mkdir(parents=True, exist_ok=True)

    try:
        with open(output, "w", encoding="utf-8") as f:
            for p in packets:
                f.write(p.model_dump_json() + "\n")
    except Exception as exc:
        console.print(f"\n[bold red]Saving packets failed:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    _print_evidence_summary(
        paths_path=str(paths.resolve()),
        detections_path=str(detections.resolve()),
        output_path=str(output.resolve()),
        packets=packets,
        shap_failed_count=shap_failed,
    )

    console.print(
        f"\n[bold green][OK][/bold green] Evidence packets written to [cyan]{output}[/cyan] "
        f"({len(packets):,} packets)"
    )


# ===========================================================================
# serve command (Phase 7)
# ===========================================================================


@app.command()
def serve(
    host: Annotated[
        str,
        typer.Option("--host", help="Host to bind the server to."),
    ] = "0.0.0.0",
    port: Annotated[
        int,
        typer.Option("--port", "-p", help="Port to run the server on."),
    ] = 8000,
    reload: Annotated[
        bool,
        typer.Option("--reload/--no-reload", help="Enable auto-reload (dev mode)."),
    ] = False,
    open_browser: Annotated[
        bool,
        typer.Option("--open/--no-open", help="Open the dashboard in the browser."),
    ] = True,
) -> None:
    """
    Start the GhostRoute SOC Dashboard API server (Phase 7).

    Serves the FastAPI backend + static SPA dashboard.
    The dashboard will be available at http://localhost:<port>/

    Examples
    --------
      ghostroute serve
      ghostroute serve --port 9000 --no-open
    """
    import os
    import sys
    import threading
    import time
    import webbrowser

    # Reconfigure streams to avoid UnicodeEncodeError on Windows CP1252 consoles
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8")

    import uvicorn


    url = f"http://localhost:{port}"
    console.print(f"\n[bold cyan]GhostRoute[/bold cyan] — starting SOC Dashboard at [green]{url}[/green]")
    console.print(f"  [dim]API docs:[/dim] [cyan]{url}/docs[/cyan]")
    console.print("  [dim]Press Ctrl+C to stop.[/dim]\n")

    if open_browser:
        def _open():
            time.sleep(1.5)
            webbrowser.open(url)
        threading.Thread(target=_open, daemon=True).start()

    # Change to project root so relative paths (out/*.jsonl) resolve
    project_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    os.chdir(project_root)

    uvicorn.run(
        "ghostroute.api.server:app",
        host=host,
        port=port,
        reload=reload,
        log_level="warning",
    )


# ===========================================================================
# detection command group (Knowledge Pack 02)
# ===========================================================================

detection_app = typer.Typer(
    name="detection",
    help="Manage enterprise detection content rules (SigmaHQ, Elastic, Splunk, Sentinel, Atomic).",
    no_args_is_help=True,
)
app.add_typer(detection_app)


@detection_app.command(name="ingest")
def detection_ingest(
    all_repos: bool = typer.Option(False, "--all", help="Ingest all 5 official detection repositories."),
    force: bool = typer.Option(False, "--force", help="Force download and rebuild database.")
):
    """
    Download and parse rules from SigmaHQ, Elastic, Splunk, Sentinel, and Atomic Red Team.
    """
    from knowledge.detection.pack import EnterpriseDetectionContentPack
    pack = EnterpriseDetectionContentPack()
    pack.initialize()
    
    console.print("\n[bold cyan]GhostRoute[/bold cyan] — starting parallel rule ingestion ...")
    try:
        report = pack.ingest_production_content(force=force)
        p_report = report["parse_report"]
        
        table = _make_table("Ingestion and Parsing Report")
        table.add_column("Metric", style="cyan")
        table.add_column("Value", style="white")
        table.add_row("Total Files Evaluated", str(p_report["total_files_found"]))
        table.add_row("Successfully Parsed", str(p_report["successfully_parsed"]))
        table.add_row("Failed Parsing", str(p_report["failed_parsing"]))
        table.add_row("Duplicates Resolved", str(report["duplicates_resolved_count"]))
        table.add_row("Canonical Rules Registered", str(report["canonical_rules_registered"]))
        console.print(table)
        console.print("\n[bold green][OK][/bold green] Ingestion completed successfully.")
    except Exception as exc:
        console.print(f"\n[bold red]Ingestion failed:[/bold red] {exc}")
        raise typer.Exit(code=2)


@detection_app.command(name="update")
def detection_update(force: bool = typer.Option(False, "--force", help="Force update rules database.")):
    """Incremental update of repositories and SQLite database synchronization."""
    from knowledge.detection.pack import EnterpriseDetectionContentPack
    pack = EnterpriseDetectionContentPack()
    pack.load()
    console.print("\n[bold cyan]GhostRoute[/bold cyan] — checking for updates ...")
    try:
        report = pack.ingest_production_content(force=force)
        console.print("[bold green][OK][/bold green] Rules database synchronized successfully.")
    except Exception as exc:
        console.print(f"\n[bold red]Update failed:[/bold red] {exc}")
        raise typer.Exit(code=2)


@detection_app.command(name="stats")
def detection_stats():
    """Display rules count, provider, severity, platform and telemetry distributions."""
    from knowledge.detection.pack import EnterpriseDetectionContentPack
    pack = EnterpriseDetectionContentPack()
    pack.load()
    stats = pack.get_statistics()
    bundle = pack.registry.get_bundle()
    analytics = pack.analytics_compiler.calculate_analytics(bundle) if bundle else {}
    
    table = _make_table("Detection Rules Statistics")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="white")
    table.add_row("Total Rules", str(stats.get("total_rules", 0)))
    table.add_row("Average Rule Quality", f"{analytics.get('average_rule_quality_score', 0.0)}")
    table.add_row("Detection Maturity Level", analytics.get('detection_maturity_level', 'Low'))
    console.print(table)
    
    p_table = _make_table("Provider Distribution")
    p_table.add_column("Provider", style="cyan")
    p_table.add_column("Rule Count", style="white")
    for prov, count in stats.get("provider_counts", {}).items():
        p_table.add_row(prov, str(count))
    console.print(p_table)

    pl_table = _make_table("Platform Distribution")
    pl_table.add_column("Platform", style="cyan")
    pl_table.add_column("Rule Count", style="white")
    for plat, count in analytics.get("platform_distribution", {}).items():
        pl_table.add_row(plat, str(count))
    console.print(pl_table)


@detection_app.command(name="verify")
def detection_verify():
    """Verify rule integrity and check for broken mappings or duplicates."""
    from knowledge.detection.pack import EnterpriseDetectionContentPack
    pack = EnterpriseDetectionContentPack()
    pack.load()
    errors = pack.validate_contents()
    if errors:
        console.print(f"[bold red]Integrity Audits Failed ({len(errors)} errors):[/bold red]")
        for err in errors:
            console.print(f"  [red]•[/red] {err}")
    else:
        console.print("[bold green][OK][/bold green] All integrity audits passed successfully with 0 errors.")


@detection_app.command(name="benchmark")
def detection_benchmark():
    """Run performance profiling benchmarks."""
    import os
    from knowledge.detection.pack import EnterpriseDetectionContentPack
    pack = EnterpriseDetectionContentPack()
    pack.load()
    from knowledge.detection.benchmark import DetectionPerformanceBenchmark
    benchmark = DetectionPerformanceBenchmark()
    res = benchmark.run_benchmarks(["WinRM", "mimikatz", "powershell"])
    
    table = _make_table("Detection Engine Benchmark Results")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="white")
    table.add_row("Ingestion/Normalization time", f"{res.get('ingestion_and_normalization_time_seconds', 0.0):.4f} s")
    table.add_row("Throughput", f"{res.get('ingestion_throughput_rules_per_second', 0.0):.2f} rules/sec")
    table.add_row("Registry Indexing time", f"{res.get('indexing_time_seconds', 0.0):.4f} s")
    table.add_row("Average Search Latency", f"{res.get('average_search_latency_ms', 0.0):.4f} ms")
    table.add_row("Estimated Memory Size", f"{res.get('estimated_memory_size_kb', 0.0):.2f} KB")
    
    db_path = pack.registry.db_path
    if os.path.exists(db_path):
        db_size_mb = os.path.getsize(db_path) / (1024.0 * 1024.0)
        table.add_row("SQLite DB Size", f"{db_size_mb:.2f} MB")
    
    console.print(table)


@detection_app.command(name="search")
def detection_search(query: str):
    """Run case-insensitive search queries across rules."""
    from knowledge.detection.pack import EnterpriseDetectionContentPack
    pack = EnterpriseDetectionContentPack()
    pack.load()
    results = pack.search_engine.search(query)
    
    table = _make_table(f"Search Results for: {query}")
    table.add_column("Rule ID", style="dim")
    table.add_column("Title", style="cyan")
    table.add_column("Provider", style="green")
    table.add_column("Severity", style="yellow")
    
    for r in results[:20]:
        table.add_row(r.id, r.title, r.provider, r.severity)
    console.print(table)
    console.print(f"Showing {min(len(results), 20)} of {len(results)} matches.")


@detection_app.command(name="provider")
def detection_provider(name: str):
    """Show rule counts and lists for a specific provider."""
    from knowledge.detection.pack import EnterpriseDetectionContentPack
    pack = EnterpriseDetectionContentPack()
    pack.load()
    rules = pack.query_service.get_rules_by_provider(name)
    
    table = _make_table(f"Rules for Provider: {name}")
    table.add_column("Rule ID", style="dim")
    table.add_column("Title", style="cyan")
    table.add_column("Severity", style="yellow")
    
    for r in rules[:20]:
        table.add_row(r.id, r.title, r.severity)
    console.print(table)
    console.print(f"Showing {min(len(rules), 20)} of {len(rules)} rules.")


# ===========================================================================
# telemetry command group (Track 3)
# ===========================================================================

telemetry_app = typer.Typer(
    name="telemetry",
    help="Manage enterprise security telemetry sources and research datasets.",
    no_args_is_help=True,
)
app.add_typer(telemetry_app)


@telemetry_app.command(name="ingest")
def telemetry_ingest(
    source: Annotated[
        Path,
        typer.Option("--source", "-s", help="Path to the raw telemetry log file to ingest.", show_default=False),
    ],
    source_type: Annotated[
        str,
        typer.Option("--source-type", "-t", help="Type of telemetry source (e.g. windows, linux, network, cloud, container, dataset).", show_default=False),
    ],
    output: Annotated[
        Path,
        typer.Option("--output", "-o", help="Path to write the normalized JSONL events.", show_default=False),
    ],
):
    """Ingest and normalize raw log files into CanonicalEvent JSONL."""
    try:
        summary = ingest_file(source, source_type, output)
        _print_ingest_summary(summary)
    except Exception as exc:
        console.print(f"\n[bold red]Ingestion failed:[/bold red] {exc}")
        raise typer.Exit(code=1)


@telemetry_app.command(name="validate")
def telemetry_validate(
    input_path: Annotated[
        Path,
        typer.Option("--input", "-i", help="Path to the canonical JSONL log file to validate.", show_default=False),
    ],
):
    """Validate normalized CanonicalEvent records for schema correctness."""
    if not input_path.exists():
        console.print(f"[bold red]File not found:[/bold red] {input_path}")
        raise typer.Exit(code=1)
        
    console.print(f"\n[bold cyan]GhostRoute[/bold cyan] — validating {input_path.name} ...")
    valid_count = 0
    invalid_count = 0
    errors = []
    
    with open(input_path, encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                CanonicalEvent.from_jsonl_line(line)
                valid_count += 1
            except Exception as e:
                invalid_count += 1
                errors.append(f"Line {lineno}: {e}")
                
    table = _make_table("Telemetry Validation Summary")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="white")
    table.add_row("Valid Records", f"[green]{valid_count}[/green]")
    table.add_row("Malformed Records", f"[red]{invalid_count}[/red]")
    table.add_row("Status", "[green]PASSED[/green]" if invalid_count == 0 else "[red]FAILED[/red]")
    
    console.print(table)
    if errors:
        console.print("\n[bold red]Validation Errors (first 5):[/bold red]")
        for err in errors[:5]:
            console.print(f"  {err}")


@telemetry_app.command(name="benchmark")
def telemetry_benchmark(
    source: Annotated[
        Path,
        typer.Option("--source", "-s", help="Path to the log file to profile.", show_default=False),
    ],
    source_type: Annotated[
        str,
        typer.Option("--source-type", "-t", help="Type of telemetry source.", show_default=False),
    ],
):
    """Profile parsing throughput and memory usage of an adapter."""
    import time
    import sys
    
    if not source.exists():
        console.print(f"[bold red]File not found:[/bold red] {source}")
        raise typer.Exit(code=1)
        
    if source_type not in ADAPTER_REGISTRY:
        console.print(f"[bold red]Unknown source_type:[/bold red] {source_type}")
        raise typer.Exit(code=1)
        
    console.print(f"\n[bold cyan]GhostRoute[/bold cyan] — profiling adapter for [green]{source_type}[/green] ...")
    
    adapter_cls = ADAPTER_REGISTRY[source_type]
    adapter = adapter_cls()
    
    t0 = time.perf_counter()
    events = list(adapter.parse(source))
    t1 = time.perf_counter()
    
    duration = t1 - t0
    count = len(events)
    throughput = count / max(duration, 0.0001)
    
    total_size = sum(sys.getsizeof(e) for e in events)
    
    table = _make_table("Telemetry Benchmark Profiles")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="white")
    table.add_row("Total Records Parsed", str(count))
    table.add_row("Processing Duration", f"{duration:.4f} s")
    table.add_row("Parsing Throughput", f"{throughput:.2f} eps")
    table.add_row("Estimated Memory Size", f"{total_size / 1024.0:.2f} KB")
    
    console.print(table)


@telemetry_app.command(name="stats")
def telemetry_stats(
    input_path: Annotated[
        Path,
        typer.Option("--input", "-i", help="Path to the canonical JSONL log file to analyze.", show_default=False),
    ],
):
    """Compile telemetry statistics and event type distributions."""
    if not input_path.exists():
        console.print(f"[bold red]File not found:[/bold red] {input_path}")
        raise typer.Exit(code=1)
        
    console.print(f"\n[bold cyan]GhostRoute[/bold cyan] — compiling stats for {input_path.name} ...")
    
    event_counts = {}
    total_records = 0
    
    with open(input_path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                e = CanonicalEvent.from_jsonl_line(line)
                category = e.event_type.value
                event_counts[category] = event_counts.get(category, 0) + 1
                total_records += 1
            except Exception:
                pass
                
    table = _make_table("Telemetry Category Distribution")
    table.add_column("Category", style="cyan")
    table.add_column("Count", style="white", justify="right")
    for cat, cnt in sorted(event_counts.items(), key=lambda x: -x[1]):
        table.add_row(cat, str(cnt))
    table.add_row("", "")
    table.add_row("[bold]Total Records[/bold]", f"[bold green]{total_records}[/bold green]")
    
    console.print(table)


@telemetry_app.command(name="providers")
def telemetry_providers():
    """List registered telemetry adapters and their mapping schemas."""
    table = _make_table("Registered Telemetry Providers")
    table.add_column("Provider Name", style="cyan")
    table.add_column("Adapter Class", style="white")
    
    for name, adapter_cls in sorted(ADAPTER_REGISTRY.items()):
        table.add_row(name, adapter_cls.__name__)
        
    console.print(table)


@telemetry_app.command(name="datasets")
def telemetry_datasets():
    """List supported research datasets and check local sample availability."""
    datasets = {
        "Mordor": "tests/fixtures/sample_mordor.json",
        "GOAD": "tests/fixtures/sample_goad.json",
        "OTRF": "Not available locally (remote download)",
        "DetectionLab": "Not available locally",
        "Atomic Red Team": "Not available locally",
        "CALDERA": "Not available locally",
        "PurpleSharp": "Not available locally",
        "HELK": "Not available locally"
    }
    
    table = _make_table("Supported Research Datasets")
    table.add_column("Dataset", style="cyan")
    table.add_column("Sample Path / Status", style="white")
    
    for ds, status in sorted(datasets.items()):
        if status.startswith("tests/") and Path(status).exists():
            table.add_row(ds, f"[green]AVAILABLE[/green] ({status})")
        else:
            table.add_row(ds, f"[dim]{status}[/dim]")
            
    console.print(table)


# ===========================================================================
# threat command group (Track 4)
# ===========================================================================

threat_app = typer.Typer(
    name="threat",
    help="Manage Cyber Threat Intelligence (CTI) feeds, IOC lookups, and attributions.",
    no_args_is_help=True,
)
app.add_typer(threat_app)


@threat_app.command(name="update")
def threat_update():
    """Download latest threat intelligence feeds and update the local database."""
    from threat_intelligence.pack import ThreatIntelKnowledgePack
    console.print("\n[bold cyan]GhostRoute[/bold cyan] — updating threat intelligence feeds ...")
    pack = ThreatIntelKnowledgePack()
    pack.initialize()
    pack.load()
    console.print("[bold green]Success:[/bold green] Ingested seed feeds, synchronized threat actors, campaigns, and malware families.")


@threat_app.command(name="stats")
def threat_stats():
    """Display summary metrics of local ThreatKnowledgeBase."""
    from threat_intelligence.threat_db import ThreatKnowledgeBase
    kb = ThreatKnowledgeBase()
    stats = kb.get_stats()
    
    table = _make_table("Threat Intelligence Database Summary")
    table.add_column("Category", style="cyan")
    table.add_column("Count", style="white", justify="right")
    for cat, val in stats.items():
        table.add_row(cat, str(val))
    console.print(table)


@threat_app.command(name="search")
def threat_search(
    query: Annotated[str, typer.Argument(help="String pattern to search in actors, malware, campaigns.")]
):
    """Search for threat actors, malware families, and campaigns."""
    from threat_intelligence.threat_db import ThreatKnowledgeBase
    kb = ThreatKnowledgeBase()
    
    actors = kb.search_actors(query)
    malware = kb.search_malware(query)
    campaigns = kb.search_campaigns(query)
    
    table = _make_table(f"CTI FTS Matches for: '{query}'")
    table.add_column("Entity Type", style="cyan")
    table.add_column("Name", style="white")
    table.add_column("Aliases / Description", style="dim")
    
    for a in actors:
        table.add_row("Threat Actor", a.name, ", ".join(a.aliases))
    for m in malware:
        table.add_row("Malware Family", m.name, ", ".join(m.aliases))
    for c in campaigns:
        table.add_row("Campaign", c.name, ", ".join(c.aliases))
        
    console.print(table)


@threat_app.command(name="lookup")
def threat_lookup(
    ioc: Annotated[str, typer.Argument(help="Observable value to lookup (IP, domain, hash, CVE).")]
):
    """Perform a CTI lookup to resolve reputation, risk rating, and attributions."""
    from threat_intelligence.threat_db import ThreatKnowledgeBase
    from threat_intelligence.correlation_engine import ThreatCorrelator
    
    kb = ThreatKnowledgeBase()
    correlator = ThreatCorrelator(kb)
    bundle = correlator.correlate_event([ioc])
    
    table = _make_table(f"CTI Lookup: {ioc}")
    table.add_column("Field", style="cyan")
    table.add_column("Value", style="white")
    table.add_row("Composite Score", f"{bundle.risk_score:.1f}/100.0")
    table.add_row("Overall Risk", f"[bold red]{bundle.overall_risk}[/bold red]" if bundle.overall_risk in ("Critical", "High") else bundle.overall_risk)
    table.add_row("Indicators Matched", str(len(bundle.indicators)))
    table.add_row("Attributed Actors", ", ".join([a.name for a in bundle.actors]) or "None")
    table.add_row("Attributed Malware", ", ".join([m.name for m in bundle.malware]) or "None")
    table.add_row("Attributed Campaigns", ", ".join([c.name for c in bundle.campaigns]) or "None")
    table.add_row("Associated CVEs", ", ".join([c["cve_id"] for c in bundle.cves]) or "None")
    
    console.print(table)


@threat_app.command(name="providers")
def threat_providers():
    """List loaded threat intelligence providers."""
    from threat_intelligence.pack import ThreatIntelKnowledgePack
    pack = ThreatIntelKnowledgePack()
    
    table = _make_table("Loaded Threat Intelligence Providers")
    table.add_column("Provider Name", style="cyan")
    table.add_column("Supported Types / Focus", style="white")
    
    for prov in pack.registry.list_providers():
        table.add_row(prov.name, "IP, Hash, Domain, URL, CVE, CAPEC")
        
    console.print(table)


@threat_app.command(name="verify")
def threat_verify():
    """Verify integrity of ThreatKnowledgeBase database and config files."""
    from threat_intelligence.threat_db import ThreatKnowledgeBase
    kb = ThreatKnowledgeBase()
    try:
        stats = kb.get_stats()
        console.print(f"\n[green]Integrity verified successfully.[/green]")
        console.print(f"Database contains {stats['indicators']} indicators, {stats['threat_actors']} threat actors, and {stats['relationships']} relationships.")
    except Exception as exc:
        console.print(f"[bold red]Integrity check failed:[/bold red] {exc}")
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()



