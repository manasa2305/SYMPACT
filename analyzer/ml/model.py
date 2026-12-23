
# SYMPACT - Isolation Forest anomaly detector
#
# anomaly_score is a rough normalization of the Isolation Forest decision
# function into [0, 1]. It is NOT a calibrated probability. Values near 1
# indicate the sample is far from the training distribution; values near 0
# indicate it looks normal. The threshold for flagging is set in
# integration.py, not here.

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

from analyzer.ml.features import FEATURE_ORDER, TimingFeatureExtractor

MODEL_VERSION_FILE = "model_metadata.json"


class AnomalyDetector:

    def __init__(self, model_path: Path | None = None):
        self._model = None
        self._metadata: dict = {}
        self._extractor = TimingFeatureExtractor()
        if model_path is not None:
            self._load(model_path)

    def _load(self, model_path: Path) -> None:
        model_path = Path(model_path)
        if not model_path.exists():
            return
        try:
            import joblib
            self._model = joblib.load(model_path)
            meta_path = model_path.parent / MODEL_VERSION_FILE
            if meta_path.exists():
                self._metadata = json.loads(
                    meta_path.read_text(encoding="utf-8"))
        except Exception:
            self._model = None

    @property
    def is_loaded(self) -> bool:
        return self._model is not None

    def train(self, feature_vectors: np.ndarray,
              save_path: Path | None = None) -> None:
        from sklearn.ensemble import IsolationForest
        import joblib

        self._model = IsolationForest(
            n_estimators=100,
            contamination=0.05,
            random_state=42,
        )
        self._model.fit(feature_vectors)

        self._metadata = {
            "version": datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S"),
            "trained_at": datetime.now(timezone.utc).isoformat(),
            "sample_count": int(feature_vectors.shape[0]),
            "feature_count": int(feature_vectors.shape[1]),
            "feature_names": list(FEATURE_ORDER),
        }

        if save_path is not None:
            save_path = Path(save_path)
            save_path.parent.mkdir(parents=True, exist_ok=True)
            joblib.dump(self._model, save_path)
            meta_path = save_path.parent / MODEL_VERSION_FILE
            meta_path.write_text(json.dumps(self._metadata, indent=2),
                                 encoding="utf-8")

    def predict(self, features: dict) -> dict:
        if not self.is_loaded:
            return {
                "anomaly_detected": False,
                "anomaly_score": 0.0,
                "model_version": None,
                "model_loaded": False,
            }

        vector = self._extractor.to_vector(features).reshape(1, -1)
        decision = float(self._model.decision_function(vector)[0])
        score = max(0.0, min(1.0, 0.5 - decision))
        label = int(self._model.predict(vector)[0])

        return {
            "anomaly_detected": label == -1,
            "anomaly_score": round(score, 4),
            "model_version": self._metadata.get("version"),
            "model_loaded": True,
        }

    def model_info(self) -> dict:
        return {
            "loaded": self.is_loaded,
            "version": self._metadata.get("version"),
            "trained_at": self._metadata.get("trained_at"),
            "sample_count": self._metadata.get("sample_count"),
            "feature_count": self._metadata.get("feature_count"),
        }
