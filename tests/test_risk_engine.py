
import unittest

from analyzer.risk_engine import calculate_risk


class TestRiskEngine(unittest.TestCase):

    def test_no_evidence_is_low_risk(self):
        result = calculate_risk({})

        self.assertEqual(result["score"], 0)
        self.assertEqual(result["status"], "LOW_RISK")
        self.assertEqual(result["evidence"], [])

    def test_suspicious_evidence(self):
        result = calculate_risk({
            "unexpected_hid": True,
            "automatic_input": True,
        })

        self.assertEqual(result["score"], 45)
        self.assertEqual(result["status"], "SUSPICIOUS")

    def test_high_risk_threshold(self):
        result = calculate_risk({
            "automatic_input": True,
            "suspicious_process": True,
            "identity_changed": True,
        })

        self.assertEqual(result["score"], 70)
        self.assertEqual(result["status"], "HIGH_RISK")

    def test_score_is_capped_at_100(self):
        result = calculate_risk({
            "unexpected_hid": True,
            "automatic_input": True,
            "identity_changed": True,
            "suspicious_process": True,
            "unexpected_network": True,
        })

        self.assertEqual(result["score"], 100)
        self.assertEqual(result["status"], "HIGH_RISK")

    def test_score_20_is_low_risk(self):
        result = calculate_risk({
            "unexpected_hid": True,
        })

        self.assertEqual(result["score"], 20)
        self.assertEqual(result["status"], "LOW_RISK")
	
    def test_score_25_is_suspicious(self):
        result = calculate_risk({
            "automatic_input": True,
        })

        self.assertEqual(result["score"], 25)
        self.assertEqual(result["status"], "SUSPICIOUS")	
    def test_unknown_evidence_is_ignored(self):
        result = calculate_risk({
            "unknown_indicator": True,
        })

        self.assertEqual(result["score"], 0)
        self.assertEqual(result["status"], "LOW_RISK")
        self.assertEqual(result["evidence"], [])

if __name__ == "__main__":
    unittest.main()
