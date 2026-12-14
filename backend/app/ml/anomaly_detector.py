"""Isolation Forest behavioral anomaly detection, training, validation, and drift analysis."""

from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import f1_score, precision_score, recall_score
from sklearn.preprocessing import StandardScaler

from app.ml.features import FEATURE_NAMES


def generate_reference_datasets(seed: int = 42) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Build deterministic baseline normal windows and labeled validation set for model verification."""
    rng = np.random.default_rng(seed)

    def _sample_normal(n: int) -> np.ndarray:
        return np.column_stack(
            [
                rng.integers(2, 22, size=n),          # process_exec_count
                rng.integers(2, 14, size=n),          # unique_process_names
                np.zeros(n),                          # suspicious_parent_child_count
                rng.binomial(1, 0.03, size=n),        # temp_dir_exec_count
                rng.integers(0, 8, size=n),           # file_mod_rate
                rng.binomial(1, 0.05, size=n),        # executable_file_events
                rng.integers(1, 8, size=n),           # unique_dest_ips
                rng.integers(1, 18, size=n),          # outbound_conn_frequency
                rng.uniform(0.0, 0.15, size=n),       # unusual_hour_ratio
                rng.uniform(0.0, 1.4, size=n),        # cpu_deviation
                rng.binomial(1, 0.04, size=n),        # auth_failure_count
            ]
        ).astype(float)

    def _sample_anomalous(n: int) -> np.ndarray:
        return np.column_stack(
            [
                rng.integers(35, 110, size=n),        # process burst
                rng.integers(15, 45, size=n),
                rng.integers(1, 5, size=n),           # suspicious parent-child
                rng.integers(2, 12, size=n),          # temp dir execs
                rng.integers(30, 140, size=n),        # mass file modification
                rng.integers(3, 20, size=n),          # executable drops
                rng.integers(14, 55, size=n),         # many destination IPs
                rng.integers(40, 150, size=n),        # outbound burst
                rng.uniform(0.4, 1.0, size=n),        # off-hours activity
                rng.uniform(2.5, 6.0, size=n),        # high CPU z-score
                rng.integers(5, 30, size=n),          # auth failures
            ]
        ).astype(float)

    train_normal = _sample_normal(400)
    val_normal = _sample_normal(120)
    val_anom = _sample_anomalous(40)
    x_val = np.vstack([val_normal, val_anom])
    y_val = np.concatenate([np.zeros(len(val_normal), dtype=int), np.ones(len(val_anom), dtype=int)])
    return train_normal, x_val, y_val


class BehavioralAnomalyDetector:
    """Wraps StandardScaler + IsolationForest with explainable feature deviations."""

    def __init__(
        self,
        scaler: StandardScaler,
        model: IsolationForest,
        feature_means: np.ndarray,
        feature_stds: np.ndarray,
    ) -> None:
        self.scaler = scaler
        self.model = model
        self.feature_means = feature_means
        self.feature_stds = feature_stds

    def score_vector(self, vector: np.ndarray) -> dict[str, Any]:
        """Return calibrated 0-100 anomaly score, confidence, and top anomalous features."""
        scaled = self.scaler.transform(vector)
        raw_decision = float(self.model.decision_function(scaled)[0])
        is_outlier = bool(self.model.predict(scaled)[0] == -1)

        # Map decision_function (typically [-0.35, +0.25]) smoothly into 0-100
        anomaly_score = int(max(0, min(100, round((0.18 - raw_decision) * 185.0))))
        confidence = round(min(0.95, max(0.35, abs(raw_decision) * 2.2 + 0.4)), 2)

        # Per-feature z-score against training baseline
        z_scores = (vector[0] - self.feature_means) / np.maximum(self.feature_stds, 1e-3)
        ranked_idx = np.argsort(-np.abs(z_scores))
        top_contributors = [
            {
                "feature": FEATURE_NAMES[i],
                "value": round(float(vector[0][i]), 3),
                "baseline_mean": round(float(self.feature_means[i]), 3),
                "z_score": round(float(z_scores[i]), 2),
            }
            for i in ranked_idx[:4]
            if abs(z_scores[i]) >= 1.5
        ]

        return {
            "anomaly_score": anomaly_score,
            "is_outlier": is_outlier,
            "raw_decision_score": round(raw_decision, 4),
            "confidence": confidence,
            "top_contributors": top_contributors,
        }

    def save(self, artifact_path: Path) -> None:
        artifact_path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(
            {
                "scaler": self.scaler,
                "model": self.model,
                "feature_means": self.feature_means,
                "feature_stds": self.feature_stds,
            },
            artifact_path,
        )

    @classmethod
    def load(cls, artifact_path: Path) -> "BehavioralAnomalyDetector":
        data = joblib.load(artifact_path)
        return cls(
            scaler=data["scaler"],
            model=data["model"],
            feature_means=data["feature_means"],
            feature_stds=data["feature_stds"],
        )


def train_and_evaluate_isolation_forest(
    *,
    artifact_path: Path,
    extra_normal_samples: np.ndarray | None = None,
    contamination: float = 0.03,
    random_state: int = 42,
) -> tuple[BehavioralAnomalyDetector, dict[str, Any]]:
    """Train IsolationForest on normal baselines, validate metrics, and persist artifact."""
    train_x, val_x, val_y = generate_reference_datasets(seed=random_state)
    if extra_normal_samples is not None and len(extra_normal_samples) > 0:
        train_x = np.vstack([train_x, extra_normal_samples])

    scaler = StandardScaler()
    train_scaled = scaler.fit_transform(train_x)
    model = IsolationForest(
        n_estimators=150,
        contamination=contamination,
        random_state=random_state,
    )
    model.fit(train_scaled)

    val_scaled = scaler.transform(val_x)
    raw_preds = model.predict(val_scaled)
    y_pred = (raw_preds == -1).astype(int)

    tp = int(np.sum((y_pred == 1) & (val_y == 1)))
    fp = int(np.sum((y_pred == 1) & (val_y == 0)))
    fn = int(np.sum((y_pred == 0) & (val_y == 1)))
    tn = int(np.sum((y_pred == 0) & (val_y == 0)))

    metrics = {
        "precision": round(float(precision_score(val_y, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(val_y, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(val_y, y_pred, zero_division=0)), 4),
        "false_positive_rate": round(fp / max(fp + tn, 1), 4),
        "false_negative_rate": round(fn / max(fn + tp, 1), 4),
        "training_samples": int(len(train_x)),
        "validation_samples": int(len(val_x)),
    }

    detector = BehavioralAnomalyDetector(
        scaler=scaler,
        model=model,
        feature_means=np.mean(train_x, axis=0),
        feature_stds=np.std(train_x, axis=0),
    )
    detector.save(artifact_path)
    return detector, metrics


def compute_feature_drift(
    detector: BehavioralAnomalyDetector, recent_vectors: np.ndarray
) -> dict[str, Any]:
    """Measure feature distribution shift (standardized mean drift) against model baseline."""
    if len(recent_vectors) == 0:
        return {"drift_detected": False, "mean_z_shift": 0.0, "features": {}}

    recent_means = np.mean(recent_vectors, axis=0)
    shifts = np.abs(recent_means - detector.feature_means) / np.maximum(
        detector.feature_stds, 1e-3
    )
    mean_shift = float(np.mean(shifts))
    per_feature = {
        FEATURE_NAMES[i]: round(float(shifts[i]), 3) for i in range(len(FEATURE_NAMES))
    }
    return {
        "drift_detected": mean_shift > 2.0,
        "mean_z_shift": round(mean_shift, 3),
        "samples_analyzed": int(len(recent_vectors)),
        "features": per_feature,
    }
