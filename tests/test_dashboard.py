import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["SYMPACT_SECRET_KEY"] = "test-secret-key-for-tests"

from dashboard.auth import (
    create_access_token,
    create_initial_admin,
    hash_password,
    verify_password,
)
from dashboard.database import (
    get_db,
    init_db,
    insert_device_event,
    insert_threat_alert,
    upsert_device_snapshot,
)
from dashboard.config import settings


class TestAuth(unittest.TestCase):
    def test_password_hashing(self):
        hashed = hash_password("testpassword")
        self.assertTrue(verify_password("testpassword", hashed))
        self.assertFalse(verify_password("wrongpassword", hashed))

    def test_token_creation_and_decode(self):
        from dashboard.auth import decode_token

        token = create_access_token(1, "testuser", "admin")
        payload = decode_token(token)
        self.assertEqual(payload["sub"], "1")
        self.assertEqual(payload["username"], "testuser")
        self.assertEqual(payload["role"], "admin")

    def test_invalid_token(self):
        from dashboard.auth import decode_token
        from fastapi import HTTPException

        with self.assertRaises(HTTPException):
            decode_token("invalid-token")


class TestDatabase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmpdir = tempfile.mkdtemp()
        from pathlib import Path

        settings.DB_PATH = Path(os.path.join(cls._tmpdir, "test.db"))
        init_db()
        create_initial_admin()

    def test_insert_device_event(self):
        event_id = insert_device_event(
            {
                "event_type": "device_arrival",
                "vendor_id": "1234",
                "product_id": "5678",
                "risk_score": 45,
                "risk_status": "SUSPICIOUS",
                "verdict": "NEEDS_APPROVAL",
                "evidence": ["unexpected_hid", "automatic_input"],
            }
        )
        self.assertIsNotNone(event_id)
        self.assertGreater(event_id, 0)

    def test_insert_threat_alert(self):
        alert_id = insert_threat_alert(
            {
                "alert_type": "high_risk_device",
                "severity": "high",
                "device_vendor_id": "1234",
                "device_product_id": "5678",
                "description": "High risk device detected",
                "evidence": ["crypto_auth_failed"],
                "risk_score": 80,
            }
        )
        self.assertIsNotNone(alert_id)
        self.assertGreater(alert_id, 0)

    def test_upsert_device_snapshot(self):
        upsert_device_snapshot(
            {
                "vendor_id": "abcd",
                "product_id": "ef01",
                "serial": "SN123",
                "product": "Test Device",
                "manufacturer": "TestCorp",
                "interface_classes": [3, 8],
                "trust_status": "TRUSTED",
                "risk_score": 10,
            }
        )
        with get_db() as db:
            row = db.execute(
                "SELECT * FROM device_snapshots WHERE vendor_id='abcd'"
            ).fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(row["product_id"], "ef01")
        self.assertEqual(row["trust_status"], "TRUSTED")

    def test_upsert_device_snapshot_update(self):
        upsert_device_snapshot(
            {
                "vendor_id": "abcd",
                "product_id": "ef01",
                "serial": "SN123",
                "trust_status": "BLOCKED",
                "risk_score": 80,
            }
        )
        with get_db() as db:
            row = db.execute(
                "SELECT * FROM device_snapshots WHERE vendor_id='abcd'"
            ).fetchone()
        self.assertEqual(row["trust_status"], "BLOCKED")
        self.assertEqual(row["risk_score"], 80)


class TestRiskEngine(unittest.TestCase):
    def test_basic_risk_calculation(self):
        from analyzer.risk_engine import calculate_risk

        result = calculate_risk(
            {
                "unexpected_hid": True,
                "automatic_input": True,
                "identity_changed": False,
            }
        )
        self.assertEqual(result["score"], 45)
        self.assertEqual(result["status"], "SUSPICIOUS")
        self.assertIn("unexpected_hid", result["evidence"])
        self.assertIn("automatic_input", result["evidence"])

    def test_high_risk(self):
        from analyzer.risk_engine import calculate_risk

        result = calculate_risk({"crypto_auth_failed": True})
        self.assertEqual(result["score"], 60)
        self.assertEqual(result["status"], "HIGH_RISK")

    def test_ml_and_intel_weights(self):
        from analyzer.risk_engine import calculate_risk

        result = calculate_risk(
            {
                "ml_anomaly_detected": True,
                "threat_intel_flagged": True,
            }
        )
        self.assertEqual(result["score"], 25)
        self.assertEqual(result["status"], "SUSPICIOUS")

    def test_score_capped_at_100(self):
        from analyzer.risk_engine import calculate_risk

        result = calculate_risk(
            {
                "unexpected_hid": True,
                "automatic_input": True,
                "identity_changed": True,
                "suspicious_process": True,
                "unexpected_network": True,
                "duplicate_identity": True,
                "crypto_auth_failed": True,
                "ml_anomaly_detected": True,
                "threat_intel_flagged": True,
            }
        )
        self.assertEqual(result["score"], 100)
        self.assertEqual(result["status"], "HIGH_RISK")


class TestMLFeatures(unittest.TestCase):
    def test_feature_extraction(self):
        from analyzer.ml.features import TimingFeatureExtractor, FEATURE_ORDER

        extractor = TimingFeatureExtractor()
        intervals = [50.0, 55.0, 48.0, 60.0, 52.0, 45.0, 58.0, 55.0, 50.0, 53.0]
        features = extractor.extract(intervals)
        self.assertIsInstance(features, dict)
        self.assertEqual(len(features), len(FEATURE_ORDER))
        self.assertTrue(all(isinstance(v, float) for v in features.values()))
        self.assertAlmostEqual(features["mean_interval"], 52.6, places=1)

    def test_feature_extraction_too_few_intervals(self):
        from analyzer.ml.features import TimingFeatureExtractor, FEATURE_ORDER

        extractor = TimingFeatureExtractor()
        features = extractor.extract([50.0])
        self.assertIsInstance(features, dict)
        self.assertTrue(all(v == 0.0 for v in features.values()))

    def test_to_vector(self):
        from analyzer.ml.features import TimingFeatureExtractor, FEATURE_ORDER
        import numpy as np

        extractor = TimingFeatureExtractor()
        intervals = [50.0, 55.0, 48.0, 60.0, 52.0]
        features = extractor.extract(intervals)
        vec = extractor.to_vector(features)
        self.assertIsInstance(vec, np.ndarray)
        self.assertEqual(vec.shape, (len(FEATURE_ORDER),))


class TestMLProfiles(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.mkdtemp()

    def test_profile_training(self):
        from analyzer.ml.profiles import ProfileManager, MIN_SAMPLES
        from analyzer.ml.features import TimingFeatureExtractor
        from pathlib import Path

        manager = ProfileManager(Path(self._tmpdir))
        extractor = TimingFeatureExtractor()
        for _ in range(MIN_SAMPLES + 5):
            features = extractor.extract(
                [50.0, 55.0, 48.0, 60.0, 52.0, 45.0, 58.0, 55.0, 50.0, 53.0]
            )
            manager.update_profile("test-device", features, trusted=True)
        profile = manager.get_profile("test-device")
        self.assertIsNotNone(profile)
        self.assertTrue(profile.is_trained)
        self.assertGreaterEqual(profile.sample_count, MIN_SAMPLES)

    def test_profile_deviation(self):
        from analyzer.ml.profiles import ProfileManager, MIN_SAMPLES
        from analyzer.ml.features import TimingFeatureExtractor
        from pathlib import Path

        manager = ProfileManager(Path(self._tmpdir))
        extractor = TimingFeatureExtractor()
        for _ in range(MIN_SAMPLES + 5):
            features = extractor.extract(
                [50.0, 55.0, 48.0, 60.0, 52.0, 45.0, 58.0, 55.0, 50.0, 53.0]
            )
            manager.update_profile("test-dev2", features, trusted=True)
        abnormal = extractor.extract([5.0, 3.0, 2.0, 4.0, 5.0, 3.0, 2.0, 4.0, 3.0, 5.0])
        dev = manager.compute_deviation("test-dev2", abnormal)
        self.assertIsNotNone(dev)
        self.assertGreater(dev, 0.0)

    def test_untrusted_does_not_update(self):
        from analyzer.ml.profiles import ProfileManager
        from analyzer.ml.features import TimingFeatureExtractor
        from pathlib import Path

        manager = ProfileManager(Path(self._tmpdir))
        extractor = TimingFeatureExtractor()
        features = extractor.extract(
            [50.0, 55.0, 48.0, 60.0, 52.0, 45.0, 58.0, 55.0, 50.0, 53.0]
        )
        profile = manager.update_profile("untrusted-dev", features, trusted=False)
        self.assertEqual(profile.sample_count, 0)


class TestMLModel(unittest.TestCase):
    def test_model_no_model_loaded(self):
        from analyzer.ml.model import AnomalyDetector

        detector = AnomalyDetector()
        features = {
            "mean_interval": 50.0,
            "std_interval": 5.0,
            "min_interval": 40.0,
            "max_interval": 60.0,
            "p95_interval": 58.0,
            "keys_per_second": 20.0,
            "coefficient_of_variation": 0.1,
            "short_interval_ratio": 0.0,
            "burst_frequency": 0.0,
            "timing_consistency": 0.9,
        }
        result = detector.predict(features)
        self.assertFalse(result["anomaly_detected"])
        self.assertEqual(result["anomaly_score"], 0.0)
        self.assertFalse(result["model_loaded"])

    def test_model_train_and_predict(self):
        from analyzer.ml.model import AnomalyDetector
        from analyzer.ml.features import TimingFeatureExtractor, FEATURE_ORDER
        import numpy as np
        from pathlib import Path

        extractor = TimingFeatureExtractor()
        normal_intervals = [[50.0 + i * 0.1] * 10 for i in range(200)]
        vectors = []
        for intervals in normal_intervals:
            f = extractor.extract(intervals)
            vectors.append(extractor.to_vector(f))
        X = np.vstack(vectors)

        tmpdir = tempfile.mkdtemp()
        save_path = Path(tmpdir) / "model.joblib"
        detector = AnomalyDetector()
        detector.train(X, save_path=save_path)
        self.assertTrue(detector.is_loaded)

        normal_features = extractor.extract([50.0] * 10)
        result = detector.predict(normal_features)
        self.assertTrue(result["model_loaded"])


class TestIntelligence(unittest.TestCase):
    def test_known_threats(self):
        from analyzer.intelligence.known_threats import KnownThreatProvider

        provider = KnownThreatProvider()
        result = provider.lookup_device("16c0", "0477")
        self.assertIsNotNone(result)
        self.assertGreater(result.confidence, 0.0)
        self.assertIn("Digispark", result.indicators[0])

    def test_known_threats_safe_device(self):
        from analyzer.intelligence.known_threats import KnownThreatProvider

        provider = KnownThreatProvider()
        result = provider.lookup_device("0000", "0000")
        self.assertIsNone(result)

    def test_normalizer(self):
        from analyzer.intelligence.normalizer import normalize_results
        from analyzer.intelligence.provider import IntelResult

        results = [
            IntelResult(
                source="test",
                confidence=0.3,
                is_known_malicious=False,
                indicators=["Known HID attack tool: Digispark"],
                advisories=["Verify device purpose before trusting"],
            )
        ]
        normalized = normalize_results(results)
        self.assertIsInstance(normalized, dict)
        self.assertFalse(normalized["is_flagged"])
        self.assertAlmostEqual(normalized["max_confidence"], 0.3)
        self.assertEqual(len(normalized["indicators"]), 1)

    def test_risk_evidence(self):
        from analyzer.intelligence.normalizer import normalize_results, risk_evidence
        from analyzer.intelligence.provider import IntelResult

        results = [
            IntelResult(
                source="test-provider",
                confidence=0.8,
                is_known_malicious=True,
                indicators=["Known HID attack tool"],
            )
        ]
        normalized = normalize_results(results)
        evidence = risk_evidence(normalized)
        self.assertTrue(evidence["threat_intel_flagged"])
        self.assertAlmostEqual(evidence["intel_confidence"], 0.8)


class TestIntelCache(unittest.TestCase):
    def test_cache_set_and_get(self):
        from analyzer.intelligence.cache import IntelCache
        from pathlib import Path

        tmpdir = tempfile.mkdtemp()
        cache = IntelCache(Path(tmpdir), default_ttl_seconds=3600)
        cache.set("16c0:0477", {"confidence": 0.3, "source": "test"})
        result = cache.get("16c0:0477")
        self.assertIsNotNone(result)
        self.assertEqual(result["confidence"], 0.3)

    def test_cache_miss(self):
        from analyzer.intelligence.cache import IntelCache
        from pathlib import Path

        tmpdir = tempfile.mkdtemp()
        cache = IntelCache(Path(tmpdir), default_ttl_seconds=3600)
        result = cache.get("0000:0000")
        self.assertIsNone(result)


class TestTimingDetector(unittest.TestCase):
    def test_get_intervals(self):
        from analyzer.timing.detector import KeystrokeDetector

        detector = KeystrokeDetector()
        detector.feed("dev1", "a", True, 100.0)
        detector.feed("dev1", "a", False, 110.0)
        detector.feed("dev1", "b", True, 150.0)
        detector.feed("dev1", "b", False, 160.0)
        detector.feed("dev1", "c", True, 200.0)
        intervals = detector.get_intervals("dev1")
        self.assertEqual(len(intervals), 2)
        self.assertAlmostEqual(intervals[0], 50.0)
        self.assertAlmostEqual(intervals[1], 50.0)

    def test_get_intervals_empty_source(self):
        from analyzer.timing.detector import KeystrokeDetector

        detector = KeystrokeDetector()
        intervals = detector.get_intervals("nonexistent")
        self.assertEqual(intervals, [])

    def test_fast_run_alarm(self):
        from analyzer.timing.detector import KeystrokeDetector

        detector = KeystrokeDetector(fast_ms=20.0, fast_run=3)
        alarm = None
        t = 0.0
        for i, key in enumerate("abcdefgh"):
            a = detector.feed("fast-dev", key, True, t)
            detector.feed("fast-dev", key, False, t + 5.0)
            if a is not None:
                alarm = a
            t += 10.0
        self.assertIsNotNone(alarm)
        self.assertEqual(alarm.rule, "usblock-fast-run")

    def test_no_alarm_for_normal_typing(self):
        from analyzer.timing.detector import KeystrokeDetector

        detector = KeystrokeDetector()
        alarm = None
        t = 0.0
        for key in "hello":
            a = detector.feed("normal-dev", key, True, t)
            detector.feed("normal-dev", key, False, t + 50.0)
            if a is not None:
                alarm = a
            t += 100.0
        self.assertIsNone(alarm)


class TestBridge(unittest.TestCase):
    def test_bridge_import(self):
        from dashboard.bridge import (
            on_device_arrival,
            on_device_removal,
            on_trust_decision,
            on_anomaly_detected,
            on_enforcement_action,
        )
        self.assertTrue(callable(on_device_arrival))
        self.assertTrue(callable(on_trust_decision))

    def test_websocket_manager_import(self):
        from dashboard.websocket import ConnectionManager

        mgr = ConnectionManager()
        self.assertIsNotNone(mgr)


class TestConfig(unittest.TestCase):
    def test_settings_defaults(self):
        self.assertEqual(settings.ALGORITHM, "HS256")
        self.assertEqual(settings.ACCESS_TOKEN_EXPIRE_MINUTES, 60)
        self.assertIsNotNone(settings.SECRET_KEY)

    def test_cors_origins(self):
        self.assertIsInstance(settings.CORS_ORIGINS, list)
        self.assertIn("http://localhost:3000", settings.CORS_ORIGINS)


if __name__ == "__main__":
    unittest.main()
