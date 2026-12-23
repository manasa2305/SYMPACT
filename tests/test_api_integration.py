import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["SYMPACT_SECRET_KEY"] = "test-secret-key-for-api-tests"
os.environ["SYMPACT_ADMIN_PASSWORD"] = "test-admin-pass"

from pathlib import Path

from dashboard.config import settings
from dashboard.database import init_db
from dashboard.auth import create_initial_admin

_tmpdir = tempfile.mkdtemp()
settings.DB_PATH = Path(os.path.join(_tmpdir, "test_api.db"))

init_db()
create_initial_admin()

from fastapi.testclient import TestClient

from dashboard.app import create_app

app = create_app()
client = TestClient(app)


def get_auth_header():
    resp = client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "test-admin-pass"},
    )
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


class TestHealthEndpoint(unittest.TestCase):
    def test_health(self):
        resp = client.get("/api/health")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["service"], "sympact-dashboard")


class TestAuthAPI(unittest.TestCase):
    def test_login_success(self):
        resp = client.post(
            "/api/auth/login",
            json={"username": "admin", "password": "test-admin-pass"},
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertIn("access_token", data)
        self.assertEqual(data["token_type"], "bearer")
        self.assertEqual(data["role"], "admin")

    def test_login_wrong_password(self):
        resp = client.post(
            "/api/auth/login",
            json={"username": "admin", "password": "wrong"},
        )
        self.assertEqual(resp.status_code, 401)

    def test_me_authenticated(self):
        headers = get_auth_header()
        resp = client.get("/api/auth/me", headers=headers)
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["username"], "admin")
        self.assertEqual(data["role"], "admin")

    def test_me_unauthenticated(self):
        resp = client.get("/api/auth/me")
        self.assertIn(resp.status_code, [401, 403])

    def test_register_requires_admin(self):
        headers = get_auth_header()
        resp = client.post(
            "/api/auth/register",
            json={"username": "analyst1", "password": "pass1234", "role": "analyst"},
            headers=headers,
        )
        self.assertIn(resp.status_code, [200, 201, 400])
        if resp.status_code in [200, 201]:
            data = resp.json()
            self.assertEqual(data["username"], "analyst1")


class TestOverviewAPI(unittest.TestCase):
    def test_stats(self):
        headers = get_auth_header()
        resp = client.get("/api/overview/stats", headers=headers)
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertIn("total_devices", data)
        self.assertIn("threat_level", data)

    def test_recent_events(self):
        headers = get_auth_header()
        resp = client.get("/api/overview/recent-events", headers=headers)
        self.assertEqual(resp.status_code, 200)
        self.assertIsInstance(resp.json(), list)

    def test_charts_events_timeline(self):
        headers = get_auth_header()
        resp = client.get("/api/overview/charts/events-timeline", headers=headers)
        self.assertEqual(resp.status_code, 200)

    def test_charts_risk_distribution(self):
        headers = get_auth_header()
        resp = client.get("/api/overview/charts/risk-distribution", headers=headers)
        self.assertEqual(resp.status_code, 200)


class TestDevicesAPI(unittest.TestCase):
    def test_list_devices(self):
        headers = get_auth_header()
        resp = client.get("/api/devices/", headers=headers)
        self.assertEqual(resp.status_code, 200)
        self.assertIsInstance(resp.json(), list)


class TestThreatsAPI(unittest.TestCase):
    def test_alerts_list(self):
        headers = get_auth_header()
        resp = client.get("/api/threats/alerts", headers=headers)
        self.assertEqual(resp.status_code, 200)
        self.assertIsInstance(resp.json(), list)

    def test_summary(self):
        headers = get_auth_header()
        resp = client.get("/api/threats/summary", headers=headers)
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertIn("total_alerts", data)
        self.assertIn("unresolved", data)

    def test_detection_rules(self):
        headers = get_auth_header()
        resp = client.get("/api/threats/detection-rules", headers=headers)
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertIn("risk_weights", data)
        self.assertIn("ml_anomaly_detected", data["risk_weights"])


class TestTrustAPI(unittest.TestCase):
    def test_registry(self):
        headers = get_auth_header()
        resp = client.get("/api/trust/registry", headers=headers)
        self.assertEqual(resp.status_code, 200)
        self.assertIsInstance(resp.json(), list)

    def test_pending(self):
        headers = get_auth_header()
        resp = client.get("/api/trust/pending", headers=headers)
        self.assertEqual(resp.status_code, 200)

    def test_stats(self):
        headers = get_auth_header()
        resp = client.get("/api/trust/stats", headers=headers)
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertIn("total_devices", data)


class TestAuditAPI(unittest.TestCase):
    def test_logs(self):
        headers = get_auth_header()
        resp = client.get("/api/audit/logs", headers=headers)
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertTrue(isinstance(data, list) or "entries" in data)

    def test_stats(self):
        headers = get_auth_header()
        resp = client.get("/api/audit/stats", headers=headers)
        self.assertEqual(resp.status_code, 200)


class TestAnalyticsAPI(unittest.TestCase):
    def test_report(self):
        headers = get_auth_header()
        resp = client.get("/api/analytics/report?days=7", headers=headers)
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertIn("summary", data)
        self.assertIn("synthetic_data_notice", data)

    def test_device_activity(self):
        headers = get_auth_header()
        resp = client.get("/api/analytics/device-activity?days=7", headers=headers)
        self.assertEqual(resp.status_code, 200)

    def test_risk_trends(self):
        headers = get_auth_header()
        resp = client.get("/api/analytics/risk-trends?days=7", headers=headers)
        self.assertEqual(resp.status_code, 200)

    def test_ml_detections(self):
        headers = get_auth_header()
        resp = client.get("/api/analytics/ml-detections?days=7", headers=headers)
        self.assertEqual(resp.status_code, 200)


if __name__ == "__main__":
    unittest.main()
