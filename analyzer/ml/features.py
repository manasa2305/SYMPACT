
# SYMPACT - Timing feature extraction for ML anomaly detection
#
# Extracts statistical features from inter-key timing intervals.
# Only timing metadata is captured — never actual keystroke content.

from __future__ import annotations

import numpy as np

FEATURE_ORDER = (
    "mean_interval",
    "std_interval",
    "min_interval",
    "max_interval",
    "p95_interval",
    "keys_per_second",
    "coefficient_of_variation",
    "short_interval_ratio",
    "burst_frequency",
    "timing_consistency",
)

SHORT_THRESHOLD_MS = 30.0
BURST_GAP_MS = 20.0
BURST_MIN_KEYS = 3


class TimingFeatureExtractor:

    def extract(self, intervals: list[float]) -> dict:
        if not intervals or len(intervals) < 2:
            return self._empty()

        arr = np.array(intervals, dtype=np.float64)
        arr = arr[np.isfinite(arr)]
        if len(arr) < 2:
            return self._empty()

        mean = float(np.mean(arr))
        std = float(np.std(arr, ddof=1)) if len(arr) > 1 else 0.0

        kps = 1000.0 / mean if mean > 0 else 0.0
        cv = std / mean if mean > 0 else 0.0
        short_ratio = float(np.sum(arr < SHORT_THRESHOLD_MS)) / len(arr)

        burst_count = 0
        run = 0
        for interval in arr:
            if interval < BURST_GAP_MS:
                run += 1
            else:
                if run >= BURST_MIN_KEYS - 1:
                    burst_count += 1
                run = 0
        if run >= BURST_MIN_KEYS - 1:
            burst_count += 1
        burst_freq = burst_count * 100.0 / len(arr) if len(arr) > 0 else 0.0

        max_std = float(np.mean(arr))
        consistency = max(0.0, 1.0 - (std / max_std)) if max_std > 0 else 1.0

        return {
            "mean_interval": mean,
            "std_interval": std,
            "min_interval": float(np.min(arr)),
            "max_interval": float(np.max(arr)),
            "p95_interval": float(np.percentile(arr, 95)),
            "keys_per_second": kps,
            "coefficient_of_variation": cv,
            "short_interval_ratio": short_ratio,
            "burst_frequency": burst_freq,
            "timing_consistency": consistency,
        }

    def extract_from_events(self, events: list[tuple]) -> dict:
        down_times: list[float] = []
        for key, is_down, t_ms in events:
            if is_down:
                down_times.append(t_ms)
        if len(down_times) < 2:
            return self._empty()
        intervals = [
            down_times[i] - down_times[i - 1] for i in range(1, len(down_times))
        ]
        return self.extract(intervals)

    @staticmethod
    def to_vector(features: dict) -> np.ndarray:
        return np.array([features.get(f, 0.0) for f in FEATURE_ORDER],
                        dtype=np.float64)

    @staticmethod
    def _empty() -> dict:
        return {f: 0.0 for f in FEATURE_ORDER}
