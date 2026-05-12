"""
ML-based anomaly detection using IsolationForest.

Learns YOUR normal baseline (CPU, memory, disk, network connections, processes)
then flags deviations. Trains automatically after 100 data points (~17 min at
10-second intervals). Retrains every hour to adapt to new patterns.
Model is persisted to disk so Sentinel doesn't lose its baseline on restart.
"""
from __future__ import annotations

import logging
import time
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

logger = logging.getLogger(__name__)

MODEL_PATH  = Path.home() / ".sentinel" / "ml_model.joblib"
SCALER_PATH = Path.home() / ".sentinel" / "ml_scaler.joblib"

# Feature vector: [cpu%, mem%, disk%, net_bytes_sent/MB, net_bytes_recv/MB, num_connections, num_processes]
FEATURE_NAMES = ["cpu_pct", "mem_pct", "disk_pct", "net_sent_mb", "net_recv_mb", "connections", "processes"]
MIN_TRAIN_SAMPLES = 100
RETRAIN_INTERVAL  = 3600   # seconds


class MLDetector:
    def __init__(self):
        self._data:       list[list[float]] = []
        self._is_trained: bool = False
        self._model:      IsolationForest | None = None
        self._scaler:     StandardScaler | None  = None
        self._last_train: float = 0.0
        self._load_if_exists()

    def _load_if_exists(self):
        if MODEL_PATH.exists() and SCALER_PATH.exists():
            try:
                self._model   = joblib.load(MODEL_PATH)
                self._scaler  = joblib.load(SCALER_PATH)
                self._is_trained = True
                logger.info("ML detector: loaded existing model from disk")
            except Exception as e:
                logger.warning(f"ML detector: could not load model: {e}")

    def add_sample(self, metrics: dict) -> float | None:
        """
        Add a metrics sample and return anomaly score (0–1) if trained,
        None if still collecting baseline.
        """
        vector = [
            metrics.get("cpu_pct",     0),
            metrics.get("mem_pct",     0),
            metrics.get("disk_pct",    0),
            metrics.get("net_sent_mb", 0),
            metrics.get("net_recv_mb", 0),
            metrics.get("connections", 0),
            metrics.get("processes",   0),
        ]
        self._data.append(vector)

        # Retrain periodically
        now = time.time()
        should_train = (
            len(self._data) >= MIN_TRAIN_SAMPLES
            and (not self._is_trained or now - self._last_train > RETRAIN_INTERVAL)
        )
        if should_train:
            self._train()

        if not self._is_trained:
            return None

        return self._score(vector)

    def _train(self):
        try:
            X = np.array(self._data[-5000:])   # cap at last 5000 samples
            self._scaler = StandardScaler()
            X_scaled = self._scaler.fit_transform(X)
            self._model = IsolationForest(
                contamination=0.05,
                n_estimators=200,
                random_state=42,
                n_jobs=-1,
            )
            self._model.fit(X_scaled)
            self._is_trained = True
            self._last_train = time.time()

            # Persist to disk
            MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
            joblib.dump(self._model,  MODEL_PATH)
            joblib.dump(self._scaler, SCALER_PATH)
            logger.info(f"ML detector: trained on {len(X)} samples")
        except Exception as e:
            logger.error(f"ML detector: training failed: {e}")

    def _score(self, vector: list[float]) -> float:
        """Return anomaly score 0–1. Higher = more anomalous."""
        try:
            X = np.array([vector])
            X_scaled = self._scaler.transform(X)
            # decision_function returns negative values for anomalies
            # raw score is negative; we map to 0–1 where 1 = most anomalous
            raw = self._model.decision_function(X_scaled)[0]
            # Typical range is roughly -0.5 to 0.5; clamp and invert
            normalized = max(0.0, min(1.0, (-raw + 0.3) / 0.6))
            return round(normalized, 4)
        except Exception:
            return 0.0

    @property
    def is_trained(self) -> bool:
        return self._is_trained

    @property
    def sample_count(self) -> int:
        return len(self._data)

    @property
    def samples_until_trained(self) -> int:
        return max(0, MIN_TRAIN_SAMPLES - len(self._data))
