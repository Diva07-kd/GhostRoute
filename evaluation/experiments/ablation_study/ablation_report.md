# GhostRoute — Ablation Study Report

This report compares the performance across three evolutionary iterations of the GhostRoute feature engineering layer.

| Iteration / Setup | ROC-AUC | PR-AUC | Precision | Recall | F1 Score | MCC | Brier Score |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **BASELINE V1 IN DOMAIN** | 1.0000 | 0.5000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| **REFACTORED V2 IN DOMAIN** | 1.0000 | 0.5000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| **GENERALIZATION V3 CROSS DOMAIN** | 0.4491 | 0.0007 | 0.0000 | 0.0000 | 0.0000 | -0.0076 | 0.0410 |
