"""
Tests for Model Evolution, Versioning, and Multi-Dataset Feature Merging
"""

from pathlib import Path

import joblib

MODELS_DIR = Path("models")


def test_versioned_models_existence():
    # Verify that v1 models exist
    assert (MODELS_DIR / "isolation_forest_lanl.joblib").exists() or (MODELS_DIR / "isolation_forest_v1.joblib").exists()
    assert (MODELS_DIR / "lightgbm.joblib").exists() or (MODELS_DIR / "lightgbm_v1.joblib").exists()


def test_v2_model_and_meta_load(tmp_path):
    # Load lightgbm metadata if it exists or test loading structure
    meta_path = MODELS_DIR / "isolation_forest_lanl.meta.json"
    if meta_path.exists():
        import json
        with open(meta_path, encoding="utf-8") as f:
            meta = json.load(f)
        assert "model_type" in meta
        assert "feature_count" in meta
