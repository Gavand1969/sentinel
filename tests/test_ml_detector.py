"""Tests for the IsolationForest anomaly detector."""
from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture
def isolated_ml(monkeypatch, tmp_path: Path):
    """Point the ML detector at a temp model path so tests are hermetic."""
    monkeypatch.setattr("src.detection.ml_detector.MODEL_PATH",  tmp_path / "m.joblib")
    monkeypatch.setattr("src.detection.ml_detector.SCALER_PATH", tmp_path / "s.joblib")
    monkeypatch.setattr("src.detection.ml_detector.MIN_TRAIN_SAMPLES", 30)


def test_returns_none_until_trained(isolated_ml):
    from src.detection.ml_detector import MLDetector

    d = MLDetector()
    score = d.add_sample({"cpu_pct": 1.0, "mem_pct": 1.0})
    assert score is None
    assert d.is_trained is False
    assert d.samples_until_trained > 0


def test_trains_after_baseline_and_scores(isolated_ml):
    from src.detection.ml_detector import MLDetector

    d = MLDetector()
    # Feed 40 stable baseline samples
    for _ in range(40):
        d.add_sample({
            "cpu_pct": 10, "mem_pct": 50, "disk_pct": 60,
            "net_sent_mb": 0.1, "net_recv_mb": 0.2,
            "connections": 30, "processes": 200,
        })
    assert d.is_trained is True
    assert d.samples_until_trained == 0

    # Normal sample → low score
    normal_score = d.add_sample({
        "cpu_pct": 11, "mem_pct": 51, "disk_pct": 60,
        "net_sent_mb": 0.1, "net_recv_mb": 0.2,
        "connections": 30, "processes": 200,
    })
    # Anomalous sample (massively out of range) → higher score
    anomaly_score = d.add_sample({
        "cpu_pct": 99, "mem_pct": 99, "disk_pct": 99,
        "net_sent_mb": 999, "net_recv_mb": 999,
        "connections": 9999, "processes": 9999,
    })
    assert normal_score is not None and anomaly_score is not None
    assert anomaly_score >= normal_score, (
        f"Expected anomaly score >= normal: {anomaly_score} vs {normal_score}"
    )
