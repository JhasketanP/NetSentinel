"""Isolation Forest anomaly detection with human-readable explanations."""

from __future__ import annotations

from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

from .features import FEATURE_COLUMNS

MIN_SAMPLES = 10
HIGH_SEVERITY_SCORE = 0.65  # IsolationForest scores: ~0.5 typical, -> 1.0 very isolated
Z_THRESHOLD = 3.5


def classify_pattern(row: pd.Series) -> str:
    """Map an anomalous feature vector to a likely traffic pattern (heuristic triage label)."""
    if row["unique_dports"] >= 50 and row["syn_ratio"] > 0.5:
        return "Port scan"
    if row["syn_count"] >= 200 and row["unique_services"] <= 5 and row["syn_ratio"] > 0.8:
        return "SYN flood"
    if row["icmp_count"] >= 20 and row["unique_dsts"] >= 10:
        return "ICMP sweep"
    if row["packets"] >= 200 and row["dns_count"] >= 0.8 * row["packets"]:
        return "DNS burst"
    return "Behavioural outlier"


class AnomalyDetector:
    """Unsupervised detector for per-host, per-window traffic behaviour.

    Isolation Forest isolates points with random axis-aligned splits; points
    that need fewer splits are more anomalous. Tree models are invariant to
    monotonic feature scaling, so no scaler is needed.

    Explanations use robust z-scores (median / MAD) so each alert lists which
    features deviate most from the host population, instead of being a black box.
    """

    def __init__(
        self,
        contamination: float | str = 0.03,
        n_estimators: int = 200,
        random_state: int = 42,
        feature_columns: list[str] | None = None,
    ) -> None:
        self.contamination = contamination
        self.n_estimators = n_estimators
        self.random_state = random_state
        self.feature_columns = feature_columns or list(FEATURE_COLUMNS)

    # ------------------------------------------------------------------ fit
    def _matrix(self, features: pd.DataFrame) -> np.ndarray:
        return features[self.feature_columns].to_numpy(dtype=float)

    def fit(self, features: pd.DataFrame) -> "AnomalyDetector":
        X = self._matrix(features)
        if len(X) < MIN_SAMPLES:
            raise ValueError(
                f"Need at least {MIN_SAMPLES} (window, host) samples to fit; got {len(X)}. "
                "Use a longer capture or a smaller window."
            )
        self.model_ = IsolationForest(
            n_estimators=self.n_estimators,
            contamination=self.contamination,
            random_state=self.random_state,
        ).fit(X)
        self.median_ = np.median(X, axis=0)
        mad = np.median(np.abs(X - self.median_), axis=0)
        self.scale_ = np.maximum.reduce([1.4826 * mad, 0.25 * X.std(axis=0), np.full(X.shape[1], 1e-6)])
        return self

    # ---------------------------------------------------------------- score
    def score(self, features: pd.DataFrame) -> pd.DataFrame:
        """Return a copy of ``features`` with score, flag, severity, pattern and reasons."""
        if not hasattr(self, "model_"):
            raise RuntimeError("Detector is not fitted; call fit() first")

        X = self._matrix(features)
        out = features.copy().reset_index(drop=True)
        out["anomaly_score"] = -self.model_.score_samples(X)
        out["is_anomaly"] = self.model_.predict(X) == -1

        z = (X - self.median_) / self.scale_
        out["reasons"] = [
            self._explain(X[i], z[i]) if flag else ""
            for i, flag in enumerate(out["is_anomaly"])
        ]
        out["pattern"] = [
            classify_pattern(row) if row["is_anomaly"] else "normal"
            for _, row in out.iterrows()
        ]
        out["severity"] = np.where(
            ~out["is_anomaly"], "none",
            np.where(out["anomaly_score"] >= HIGH_SEVERITY_SCORE, "high", "medium"),
        )
        return out

    def fit_score(self, features: pd.DataFrame) -> pd.DataFrame:
        return self.fit(features).score(features)

    def _explain(self, x: np.ndarray, z: np.ndarray, top: int = 3) -> str:
        parts = []
        for idx in np.argsort(-z)[:top]:
            if z[idx] >= Z_THRESHOLD:
                parts.append(f"{self.feature_columns[idx]}={x[idx]:.4g} (+{z[idx]:.1f} robust σ)")
        return "; ".join(parts) or "multivariate outlier (no single dominant feature)"

    # ---------------------------------------------------------- persistence
    def save(self, path: str | Path) -> None:
        joblib.dump(self, path)

    @staticmethod
    def load(path: str | Path) -> "AnomalyDetector":
        return joblib.load(path)
