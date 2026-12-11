
import json
import tempfile
import unittest
from pathlib import Path

from analyzer import baseline as bl
from analyzer.risk_engine import calculate_risk


def keyboard(**overrides):
    device = {
        "vendor_id": "046d",
        "product_id": "c31c",
        "bcd_device": "6400",
        "serial": "ABC123",
        "interface_classes": ["03"],
        "port_path": "1-2",
        "fingerprint": "fp-keyboard",
    }
    device.update(overrides)
    return device


class TestIdentityTuple(unittest.TestCase):

    def setUp(self):
        self.path = Path(tempfile.mkdtemp()) / "usb_baseline.json"
        self.registry = bl.load_baseline(self.path)
        bl.approve_device(keyboard(), self.registry, path=self.path)

    def status(self, device):
        return bl.check_device(device, self.registry)

    def test_exact_match_trusted(self):
        self.assertEqual(self.status(keyboard())["status"], "TRUSTED")

    def test_saved_file_is_v2(self):
        saved = json.loads(self.path.read_text())
        self.assertEqual(saved["version"], 2)
        self.assertIn("046d:c31c:sn=ABC123", saved["devices"])

    def test_port_move_reprompts(self):
        result = self.status(keyboard(port_path="1-3"))
        self.assertEqual(result["status"], "IDENTITY_CHANGED")
        self.assertIn("moved", result["reasons"][0])

    def test_added_storage_interface_reprompts(self):
        result = self.status(keyboard(interface_classes=["03", "08"]))
        self.assertEqual(result["status"], "IDENTITY_CHANGED")
        self.assertTrue(any("New interfaces" in r for r in result["reasons"]))

    def test_bcd_change_reprompts(self):
        result = self.status(keyboard(bcd_device="6401"))
        self.assertEqual(result["status"], "IDENTITY_CHANGED")

    def test_other_serial_reprompts(self):
        result = self.status(keyboard(serial="XYZ999"))
        self.assertEqual(result["status"], "IDENTITY_CHANGED")
        self.assertTrue(any("Serial" in r for r in result["reasons"]))

    def test_unknown_vid_pid_is_new(self):
        result = self.status(keyboard(vendor_id="1234"))
        self.assertEqual(result["status"], "NEW_DEVICE")

    def test_two_identical_models_without_serial(self):
        a = keyboard(serial=None, port_path="1-4")
        b = keyboard(serial=None, port_path="1-5")
        bl.approve_device(a, self.registry, path=self.path)
        bl.approve_device(b, self.registry, path=self.path)
        self.assertEqual(self.status(a)["status"], "TRUSTED")
        self.assertEqual(self.status(b)["status"], "TRUSTED")
        self.assertEqual(self.status(keyboard(serial=None, port_path="1-6"))
                         ["status"], "IDENTITY_CHANGED")

    def test_registry_survives_reload(self):
        reloaded = bl.load_baseline(self.path)
        self.assertEqual(bl.check_device(keyboard(), reloaded)["status"],
                         "TRUSTED")


class TestLegacyRegistry(unittest.TestCase):

    def test_v1_file_is_migrated(self):
        registry = bl.migrate({"046d:c31c": "fp-keyboard"})
        self.assertEqual(registry["version"], 2)
        result = bl.check_device(keyboard(), registry)
        self.assertEqual(result["status"], "TRUSTED")
        self.assertIn("Legacy", result["message"])

    def test_reapproval_replaces_legacy_entry(self):
        path = Path(tempfile.mkdtemp()) / "b.json"
        registry = {"046d:c31c": "fp-keyboard"}
        bl.approve_device(keyboard(), registry, path=path)
        self.assertNotIn("legacy:046d:c31c", registry["devices"])
        self.assertEqual(bl.check_device(keyboard(port_path="9-9"),
                                         registry)["status"],
                         "IDENTITY_CHANGED")


class TestInterfaceAndDuplicateChecks(unittest.TestCase):

    def test_keyboard_plus_storage_flagged(self):
        warnings = bl.interface_warnings(keyboard(interface_classes=["03", "08"]))
        self.assertEqual(len(warnings), 1)
        self.assertIn("mass storage", warnings[0])

    def test_plain_storage_not_flagged(self):
        self.assertEqual(bl.interface_warnings(
            keyboard(interface_classes=["08"])), [])

    def test_duplicate_serials_detected(self):
        found = bl.find_duplicates([keyboard(), keyboard(port_path="1-3"),
                                    keyboard(serial="OTHER")])
        self.assertEqual(found, {"046d:c31c:sn=ABC123"})

    def test_duplicate_is_suspicious(self):
        risk = calculate_risk({"duplicate_identity": True})
        self.assertEqual(risk["status"], "SUSPICIOUS")


if __name__ == "__main__":
    unittest.main()


class TestRevoke(unittest.TestCase):

    def test_revoke_removes_approval(self):
        path = Path(tempfile.mkdtemp()) / "b.json"
        registry = bl.load_baseline(path)
        bl.approve_device(keyboard(), registry, path=path)
        self.assertEqual(bl.revoke_device(keyboard(), registry, path=path),
                         ["046d:c31c:sn=ABC123"])
        self.assertEqual(bl.check_device(keyboard(), registry)["status"],
                         "NEW_DEVICE")
