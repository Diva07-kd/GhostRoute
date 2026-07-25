# GhostRoute — Robustness Trial Sweeps Report

This report stress-tests the **GOAD** trained model on the **MORDOR** target dataset under various telemetry degradation scenarios.

| Scenario | ROC-AUC | PR-AUC | Precision | Recall | F1 Score | MCC | Brier Score |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **BASELINE** | 0.4807 | 0.0007 | 0.0000 | 0.0000 | 0.0000 | -0.0076 | 0.0410 |
| **MISSING SYSMON** | 0.4807 | 0.0007 | 0.0000 | 0.0000 | 0.0000 | -0.0076 | 0.0410 |
| **MISSING NETWORK** | 0.5007 | 0.5007 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0014 |
| **SPARSE 50 PERCENT** | 0.5000 | 0.5000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0383 |
| **SPARSE 80 PERCENT** | 0.4792 | 0.0034 | 0.0000 | 0.0000 | 0.0000 | -0.0173 | 0.0480 |
