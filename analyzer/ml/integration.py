
# SYMPACT - Bridges ML anomaly detection into the risk engine

from __future__ import annotations

from analyzer.ml.features import TimingFeatureExtractor
from analyzer.ml.model import AnomalyDetector
from analyzer.ml.profiles import ProfileManager

ANOMALY_THRESHOLD = 0.7
DEVIATION_THRESHOLD = 0.6

CV_SUSPICIOUS_LOW = 0.05
BURST_SUSPICIOUS_HIGH = 5.0
SHORT_RATIO_SUSPICIOUS = 0.3
KPS_SUSPICIOUS_HIGH = 25.0


def ml_evidence(features: dict,
                profile_manager: ProfileManager | None,
                anomaly_detector: AnomalyDetector | None,
                device_id: str | None = None) -> dict:
    evidence: list[str] = []
    anomaly_score = 0.0
    anomaly_detected = False
    model_loaded = False
    profile_deviation: float | None = None

    if anomaly_detector is not None:
        prediction = anomaly_detector.predict(features)
        anomaly_score = prediction["anomaly_score"]
        model_loaded = prediction["model_loaded"]
        if model_loaded and anomaly_score > ANOMALY_THRESHOLD:
            anomaly_detected = True
            evidence.append(
                f"ML anomaly score {anomaly_score:.2f} exceeds threshold "
                f"({ANOMALY_THRESHOLD})")

    if profile_manager is not None and device_id is not None:
        deviation = profile_manager.compute_deviation(device_id, features)
        if deviation is not None:
            profile_deviation = deviation
            if deviation > DEVIATION_THRESHOLD:
                evidence.append(
                    f"Deviation from device baseline ({deviation:.2f})")

    cv = features.get("coefficient_of_variation", 1.0)
    if cv < CV_SUSPICIOUS_LOW and features.get("mean_interval", 999) < 50:
        evidence.append(
            f"Unusually consistent input intervals (CV={cv:.2f})")

    burst = features.get("burst_frequency", 0.0)
    if burst > BURST_SUSPICIOUS_HIGH:
        evidence.append(
            f"High burst frequency ({burst:.1f} per 100 keys)")

    short_ratio = features.get("short_interval_ratio", 0.0)
    if short_ratio > SHORT_RATIO_SUSPICIOUS:
        evidence.append(
            f"High ratio of rapid keystrokes ({short_ratio:.2f})")

    kps = features.get("keys_per_second", 0.0)
    if kps > KPS_SUSPICIOUS_HIGH:
        evidence.append(f"Typing speed {kps:.0f} keys/s exceeds human range")

    return {
        "ml_anomaly_detected": anomaly_detected,
        "anomaly_score": anomaly_score,
        "model_loaded": model_loaded,
        "profile_deviation": profile_deviation,
        "evidence": evidence,
    }
