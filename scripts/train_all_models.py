"""
GhostRoute — Unified Model Training Script
============================================
Trains all detection models across ALL available datasets:
  - AutoEncoder (anomaly detection)
  - Isolation Forest (sparse outlier detection — kept alongside AE)
  - LightGBM Multi-task Classifier (with Platt Scaling calibration)
  - UEBA EntityBaseline (behavioral profiling)
  - TabTransformer normalizer fitting

Datasets trained on (in order):
  1. datasets/goad/       — Windows AD attacks (primary labeled dataset)
  2. datasets/lanl/       — LANL auth logs (large-scale normal behavior baseline)
  3. datasets/mordor/     — Red-team Sysmon events
  4. datasets/evtx/       — Real EVTX samples
  5. datasets/ait_lds/russellmitchell/  — AIT-LDS (after extraction)

Usage:
    uv run python scripts/train_all_models.py
    uv run python scripts/train_all_models.py --datasets goad lanl --epochs 100
    uv run python scripts/train_all_models.py --help
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

# Project root on sys.path
_project_root = Path(__file__).parent.parent
sys.path.insert(0, str(_project_root / "src"))

import structlog

log = structlog.get_logger("train_all_models")


def _discover_dataset_files(base_dir: Path, source_type: str) -> list[Path]:
    """Find all parseable files under a dataset directory."""
    if not base_dir.exists():
        print(f"Warning: dataset_dir_not_found: {base_dir}")
        return []

    extensions = {".json", ".jsonl", ".log", ".txt", ".evtx", ".csv", ".tsv", ".xml"}
    files = [
        p for p in base_dir.rglob("*")
        if p.is_file() and p.suffix.lower() in extensions and p.stat().st_size > 0
    ]
    log.info(
        "dataset_files_discovered",
        source_type=source_type,
        n_files=len(files),
        base_dir=str(base_dir),
    )
    return files[:50]  # cap at 50 files per dataset to avoid OOM


def _ingest_files(
    files: list[Path],
    source_type: str,
    max_events: int = 50_000,
) -> tuple[list, list]:
    """
    Parse files using the appropriate adapter and run feature engineering.
    Returns (canonical_events, feature_vectors).
    """
    from ghostroute.adapters.universal_adapter import ADAPTER_REGISTRY, detect_adapter
    from ghostroute.features.featurize import featurize_events

    all_canonical = []
    all_fvs = []

    # Determine adapter
    adapter_cls = ADAPTER_REGISTRY.get(source_type)

    for filepath in files:
        if len(all_canonical) >= max_events:
            break
        try:
            # Auto-detect if source_type is 'universal'
            if source_type == "universal" or adapter_cls is None:
                src_type, cls = detect_adapter(filepath)
                adapter = cls()
            else:
                adapter = adapter_cls()

            events = list(adapter.parse(filepath))
            if not events:
                continue

            # Limit the number of events to process to save training time
            events = events[:max_events]
            fvs = featurize_events(events)
            all_canonical.extend(events)
            all_fvs.extend(fvs)

            log.info(
                "file_ingested",
                filepath=str(filepath),
                events=len(events),
                fvs=len(fvs),
            )
        except Exception as exc:
            print(f"Warning: file_ingest_failed for {filepath}: {exc}")

    log.info(
        "dataset_ingested",
        source_type=source_type,
        total_events=len(all_canonical),
        total_fvs=len(all_fvs),
    )
    return all_canonical[:max_events], all_fvs[:max_events]


def train_autoencoder(all_fvs: list, models_dir: Path, epochs: int) -> None:
    """Train and save AutoEncoder."""
    from ghostroute.detection.anomaly.autoencoder_model import fit_autoencoder

    if len(all_fvs) < 10:
        log.warning("ae_skipped_insufficient_data", n=len(all_fvs))
        return

    log.info("training_autoencoder", n_samples=len(all_fvs), epochs=epochs)
    model = fit_autoencoder(all_fvs, threshold_percentile=99.0, epochs=epochs)
    out = models_dir / "autoencoder.pkl"
    model.save(out)
    log.info("autoencoder_saved", path=str(out))


def train_isolation_forest(all_fvs: list, source_type: str, models_dir: Path) -> None:
    """Train and save Isolation Forest for a source type."""
    import pickle

    from ghostroute.detection.anomaly.isolation_forest_model import (
        build_training_matrix,
        fit_isolation_forest,
    )

    if len(all_fvs) < 10:
        log.warning("if_skipped_insufficient_data", source_type=source_type, n=len(all_fvs))
        return

    log.info("training_isolation_forest", source_type=source_type, n=len(all_fvs))
    matrix = build_training_matrix(all_fvs)
    model = fit_isolation_forest(matrix, contamination=0.05)
    out = models_dir / f"isolation_forest_{source_type}.pkl"
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "wb") as fh:
        pickle.dump(model, fh)
    log.info("isolation_forest_saved", path=str(out))


def train_lightgbm(
    all_canonical: list,
    all_fvs: list,
    models_dir: Path,
) -> None:
    """Train LightGBM classifier with Platt Scaling calibration."""
    import pickle

    from ghostroute.detection.classifier.lightgbm_model import (
        build_labeled_training_set,
        fit_classifier,
    )

    log.info("building_lightgbm_training_set", n_events=len(all_canonical))

    try:
        import ghostroute.detection.classifier.lightgbm_model as lgbm_mod
        import ghostroute.features.pair_generator as pg_mod
        print("DEBUG: lightgbm_model file:", lgbm_mod.__file__)
        print("DEBUG: pair_generator file:", pg_mod.__file__)
        X, y = build_labeled_training_set(all_fvs, all_canonical)
        if len(X) < 20:
            log.warning("lgbm_skipped_insufficient_labeled_data", n=len(X))
            return

        # Check if we have more than 1 class
        unique_classes = set(y)
        if len(unique_classes) < 2:
            log.warning(
                "lgbm_skipped_single_class",
                classes=list(unique_classes),
                hint="Add labeled data with technique_label set to train classifier",
            )
            return

        log.info("training_lightgbm", n_samples=len(X), n_classes=len(unique_classes))
        print("DEBUG: X shape is", X.shape)
        model = fit_classifier(X, y)

        # Platt Scaling calibration
        try:
            from sklearn.calibration import CalibratedClassifierCV
            # Use 20% of training data for calibration
            split = max(10, int(len(X) * 0.2))
            X_cal = X[-split:]
            y_cal = y[-split:]
            calibrated = CalibratedClassifierCV(model, method="sigmoid", cv=5)
            calibrated.fit(X_cal, y_cal)
            model = calibrated
            log.info("platt_scaling_applied", n_calibration_samples=split)
        except Exception as exc:
            log.warning("platt_scaling_failed", error=str(exc))

        out = models_dir / "lgbm_classifier.pkl"
        print("DEBUG: saving lgbm to absolute path:", out.resolve())
        with open(out, "wb") as fh:
            pickle.dump(model, fh)
        log.info("lightgbm_saved", path=str(out))

        # Also save to lightgbm.joblib for graph builder compatibility
        import joblib
        joblib_path = models_dir / "lightgbm.joblib"
        joblib.dump(model, joblib_path)
        log.info("lightgbm_joblib_saved", path=str(joblib_path))

        import os
        print("DEBUG: Checking if lgbm_classifier.pkl exists inside python:", os.path.exists(out))
        print("DEBUG: Checking if lightgbm.joblib exists inside python:", os.path.exists(joblib_path))
    except Exception as exc:
        log.error("lightgbm_training_failed", error=str(exc))


def train_ueba_baseline(all_canonical: list, models_dir: Path) -> None:
    """Build and save UEBA entity baselines."""
    from ghostroute.detection.ueba.entity_baseline import EntityBaseline

    if not all_canonical:
        return

    log.info("training_ueba_baseline", n_events=len(all_canonical))
    baseline = EntityBaseline()
    baseline.build_from_events(all_canonical)

    out = models_dir / "ueba_baseline.pkl"
    baseline.save(out)
    log.info("ueba_baseline_saved", path=str(out), n_entities=baseline.entity_count)


def train_tab_transformer(all_fvs: list, models_dir: Path) -> None:
    """Fit TabTransformer normalizer."""

    from ghostroute.detection.anomaly.autoencoder_model import build_feature_matrix
    from ghostroute.detection.transformer.tab_transformer import TabTransformerEncoder

    if len(all_fvs) < 8:
        log.warning("tab_transformer_skipped", n=len(all_fvs))
        return

    log.info("fitting_tab_transformer_normalizer", n_samples=len(all_fvs))
    encoder = TabTransformerEncoder()
    matrix = build_feature_matrix(all_fvs)
    encoder.fit_normalizer(matrix)

    out = models_dir / "tab_transformer.pkl"
    encoder.save(out)
    log.info("tab_transformer_saved", path=str(out))


def main() -> int:
    parser = argparse.ArgumentParser(
        description="GhostRoute — Train all detection models on all available datasets"
    )
    parser.add_argument(
        "--datasets",
        nargs="+",
        default=["goad", "lanl", "mordor", "evtx", "ait_lds", "suricata", "zeek", "cloudtrail"],
        help="Which datasets to include",
    )
    parser.add_argument(
        "--epochs", type=int, default=50, help="AutoEncoder training epochs"
    )
    parser.add_argument(
        "--max-events", type=int, default=50_000,
        help="Max events per dataset (to avoid OOM)"
    )
    parser.add_argument(
        "--models-dir", type=Path, default=Path("models"),
        help="Directory to save trained models"
    )
    args = parser.parse_args()

    models_dir: Path = args.models_dir
    models_dir.mkdir(parents=True, exist_ok=True)

    # Dataset location map
    dataset_dirs = {
        "goad": (Path("datasets/goad"), "goad"),
        "lanl": (Path("datasets/lanl"), "lanl"),
        "mordor": (Path("datasets/mordor"), "mordor"),
        "evtx": (Path("datasets/evtx"), "evtx"),
        "ait_ads": (Path("datasets/ait_ads"), "universal"),
        "ait_lds": (Path("datasets/ait_ads"), "universal"),
        "suricata": (Path("datasets/suricata"), "universal"),
        "zeek": (Path("datasets/zeek"), "universal"),
        "cloudtrail": (Path("datasets/cloudtrail"), "universal"),
    }

    all_canonical = []
    all_fvs = []
    per_source_fvs: dict[str, list] = {}

    # ----------------------------------------------------------------
    # Step 1: Ingest all requested datasets
    # ----------------------------------------------------------------
    for ds_name in args.datasets:
        if ds_name not in dataset_dirs:
            log.warning("unknown_dataset", name=ds_name)
            continue

        ds_path, source_type = dataset_dirs[ds_name]
        files = _discover_dataset_files(ds_path, source_type)
        if not files:
            log.info("dataset_no_files", name=ds_name)
            continue

        canonical, fvs = _ingest_files(files, source_type, max_events=args.max_events)
        all_canonical.extend(canonical)
        all_fvs.extend(fvs)
        per_source_fvs[source_type] = per_source_fvs.get(source_type, []) + fvs

    log.info(
        "all_datasets_ingested",
        total_events=len(all_canonical),
        total_fvs=len(all_fvs),
    )

    if not all_fvs:
        log.error("no_data_to_train_on", hint="Check that dataset directories exist and contain parseable files")
        return 1

    # ----------------------------------------------------------------
    # Step 2: Train AutoEncoder (all data combined)
    # ----------------------------------------------------------------
    train_autoencoder(all_fvs, models_dir, args.epochs)

    # ----------------------------------------------------------------
    # Step 3: Train per-source Isolation Forest models
    # ----------------------------------------------------------------
    for source_type, fvs in per_source_fvs.items():
        train_isolation_forest(fvs, source_type, models_dir)

    # Also train a universal IF model on all data
    train_isolation_forest(all_fvs, "universal", models_dir)

    # ----------------------------------------------------------------
    # Step 4: Train LightGBM with Platt Scaling
    # ----------------------------------------------------------------
    train_lightgbm(all_canonical, all_fvs, models_dir)

    # ----------------------------------------------------------------
    # Step 5: Build UEBA Baselines
    # ----------------------------------------------------------------
    train_ueba_baseline(all_canonical, models_dir)

    # ----------------------------------------------------------------
    # Step 6: Fit TabTransformer normalizer
    # ----------------------------------------------------------------
    train_tab_transformer(all_fvs, models_dir)

    log.info("training_complete", models_dir=str(models_dir))
    print(f"\n[OK] Training complete. Models saved to: {models_dir.resolve()}")
    print(f"   Total events processed: {len(all_canonical):,}")
    print(f"   Total feature vectors:  {len(all_fvs):,}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
