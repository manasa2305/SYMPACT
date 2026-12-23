
# SYMPACT - Device-specific behavioural baselines
#
# Maintains per-device typing profiles built from trusted activity only.
# Profiles are never updated from untrusted or anomalous input to prevent
# baseline poisoning.

from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

from analyzer.ml.features import FEATURE_ORDER, TimingFeatureExtractor

MIN_SAMPLES = 50
ROLLING_ALPHA = 0.05


@dataclass
class DeviceProfile:
    device_id: str
    baseline_features: dict = field(default_factory=dict)
    sample_count: int = 0
    is_trained: bool = False
    last_updated: str = ""

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> DeviceProfile:
        return cls(
            device_id=data["device_id"],
            baseline_features=data.get("baseline_features", {}),
            sample_count=data.get("sample_count", 0),
            is_trained=data.get("is_trained", False),
            last_updated=data.get("last_updated", ""),
        )


class ProfileManager:

    def __init__(self, storage_dir: Path):
        self.storage_dir = Path(storage_dir)
        self.storage_dir.mkdir(parents=True, exist_ok=True)
        self._extractor = TimingFeatureExtractor()

    def _profile_path(self, device_id: str) -> Path:
        safe_name = device_id.replace("/", "_").replace("\\", "_").replace(":", "_")
        return self.storage_dir / f"{safe_name}.json"

    def get_profile(self, device_id: str) -> DeviceProfile | None:
        path = self._profile_path(device_id)
        if not path.exists():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            return DeviceProfile.from_dict(data)
        except (json.JSONDecodeError, KeyError, OSError):
            return None

    def _save_profile(self, profile: DeviceProfile) -> None:
        path = self._profile_path(profile.device_id)
        path.write_text(json.dumps(profile.to_dict(), indent=2),
                        encoding="utf-8")

    def update_profile(self, device_id: str, features: dict,
                       trusted: bool = True) -> DeviceProfile:
        if not trusted:
            profile = self.get_profile(device_id)
            return profile or DeviceProfile(device_id=device_id)

        profile = self.get_profile(device_id) or DeviceProfile(device_id=device_id)
        profile.sample_count += 1

        if not profile.baseline_features:
            profile.baseline_features = {
                f: features.get(f, 0.0) for f in FEATURE_ORDER
            }
        else:
            for f in FEATURE_ORDER:
                old = profile.baseline_features.get(f, 0.0)
                new = features.get(f, 0.0)
                profile.baseline_features[f] = (
                    ROLLING_ALPHA * new + (1.0 - ROLLING_ALPHA) * old
                )

        profile.is_trained = profile.sample_count >= MIN_SAMPLES
        profile.last_updated = datetime.now(timezone.utc).isoformat()
        self._save_profile(profile)
        return profile

    def compute_deviation(self, device_id: str,
                          current_features: dict) -> float | None:
        profile = self.get_profile(device_id)
        if profile is None or not profile.is_trained:
            return None

        baseline_vec = self._extractor.to_vector(profile.baseline_features)
        current_vec = self._extractor.to_vector(current_features)

        norms = np.abs(baseline_vec)
        norms = np.where(norms < 1e-9, 1.0, norms)
        normalized_diff = (current_vec - baseline_vec) / norms
        distance = float(np.linalg.norm(normalized_diff))

        return float(min(1.0, distance / 5.0))
