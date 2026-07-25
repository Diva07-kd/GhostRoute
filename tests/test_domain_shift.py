"""
Unit tests for domain shift mitigation and dataset versioning stability.
"""

from __future__ import annotations

try:
    import lightgbm as lgb
except (ImportError, OSError):
    lgb = None

import numpy as np
from datetime import UTC, datetime
from sklearn.ensemble import HistGradientBoostingClassifier
from ghostroute.schema.canonical_event import CanonicalEvent, EventType
from training.domain_adaptation import DomainAdaptationTrainer
from training.dataset_versioning import DatasetVersionRegistry


def test_domain_adaptation_tuning():
    # Construct base dummy model
    if lgb is not None:
        model = lgb.LGBMClassifier(n_estimators=5, max_depth=2, random_state=42)
    else:
        model = HistGradientBoostingClassifier(max_iter=5, max_depth=2, random_state=42)
    
    # Dummy replay features
    x = np.random.randn(10, 5)
    y = np.random.randint(0, 2, size=10)

    # Finetune model
    tuned = DomainAdaptationTrainer.fine_tune_lightgbm(model, x, y, learning_rate=0.01)

    assert tuned is not None
    assert tuned.get_params()["learning_rate"] == 0.01


def test_dataset_versioning_stable_hash():
    base_time = datetime(2026, 7, 20, 10, 0, 0, tzinfo=UTC)
    e1 = CanonicalEvent(event_id="e1", timestamp=base_time, source_type="evtx", src_entity="A", event_type=EventType.logon)
    e2 = CanonicalEvent(event_id="e2", timestamp=base_time, source_type="evtx", src_entity="B", event_type=EventType.logon)

    h1 = DatasetVersionRegistry.generate_version_signature([e1, e2])
    h2 = DatasetVersionRegistry.generate_version_signature([e2, e1])

    # Hashes should be identical regardless of input ordering
    assert h1 == h2
    assert len(h1) == 64  # SHA-256 length
