# AI/ML Model Guide

AegisEDR implements a hybrid detection engine combining deterministic MITRE ATT&CK rules with **Scikit-learn Isolation Forest** behavioral anomaly detection (`backend/app/ml/`).

## Feature Engineering (`backend/app/ml/features.py`)

For each endpoint over a rolling 60-minute window, AegisEDR extracts 11 behavioral features:
- `process_exec_count`, `unique_process_names`, `suspicious_parent_child_count`, `temp_dir_exec_count`
- `file_mod_rate`, `executable_file_events`
- `unique_dest_ips`, `outbound_conn_frequency`, `unusual_hour_ratio`
- `cpu_deviation` (z-score deviation against the endpoint's own historical heartbeat baseline)
- `auth_failure_count`

## Model Lifecycle & Drift Monitoring (`backend/app/services/ml_service.py`)

- **Training & Validation (`train_and_evaluate_isolation_forest`)**: Fits `StandardScaler` + `IsolationForest` on normal baseline windows + low-risk tenant telemetry, validates against labeled holdout evaluation windows (recording `precision`, `recall`, `f1_score`, `false_positive_rate`, `false_negative_rate`), and stores `.joblib` artifacts in `backend/model_artifacts/`.
- **Versioning & Rollback**: `POST /api/v1/ml/train`, `POST /api/v1/ml/models/{id}/deploy`, and `POST /api/v1/ml/models/{id}/rollback` manage `staged`, `active`, and `retired` model versions.
- **Drift Monitoring**: `GET /api/v1/ml/drift` computes standardized feature mean shift (`mean_z_shift`) across active endpoints against the deployed model's training distribution.

## Explainable Hybrid Scoring (`backend/app/services/scoring_service.py`)

- **Risk Score Bands**: `0–19` Informational, `20–39` Low, `40–59` Medium, `60–79` High, `80–100` Critical.
- **Safety Invariant**: An AI anomaly score without deterministic rule confirmation is never presented as proof of malware; pure behavioral anomalies are capped at `65/100` with explicit uncertainty notes and top z-score contributing features.
