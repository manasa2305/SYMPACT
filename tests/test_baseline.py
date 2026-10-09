
import unittest

from analyzer.baseline import check_device


class TestBaseline(unittest.TestCase):

    def test_new_device(self):
        device = {
            "vendor_id": "1234",
            "product_id": "5678",
            "fingerprint": "abc",
        }

        result = check_device(device, {})
        self.assertEqual(result["status"], "NEW_DEVICE")

    def test_known_device(self):
        device = {
            "vendor_id": "1234",
            "product_id": "5678",
            "fingerprint": "abc",
        }

        baseline = {"1234:5678": "abc"}
        result = check_device(device, baseline)

        self.assertEqual(result["status"], "KNOWN_DEVICE")

    def test_changed_identity(self):
        device = {
            "vendor_id": "1234",
            "product_id": "5678",
            "fingerprint": "changed",
        }

        baseline = {"1234:5678": "original"}
        result = check_device(device, baseline)

        self.assertEqual(result["status"], "IDENTITY_CHANGED")


if __name__ == "__main__":
    unittest.main()