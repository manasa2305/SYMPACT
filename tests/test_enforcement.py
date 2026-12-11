
import tempfile
import unittest
from pathlib import Path

from analyzer.enforcement import windows_policy as wp
from analyzer.enforcement.base import EnforcementError
from analyzer.enforcement.linux import LinuxSysfsEnforcer
from analyzer.enforcement.windows import WindowsPolicyEnforcer

KBD = r"USB\VID_046D&PID_C31C\ABC123"
HUB = r"USB\ROOT_HUB30\4&1A2B3C&0&0"
NEW = r"USB\VID_1234&PID_5678\SN1"
NEW_MI = r"USB\VID_1234&PID_5678&MI_00\7&1&0&0000"
NEW_HID = r"HID\VID_1234&PID_5678&MI_00\8&1&0&0000"
STALE = r"HID\VID_DEAD&PID_BEEF\9&1&0&0000"


class FakeCfgMgr:
    def __init__(self):
        self.present = {"USB": [HUB, KBD], "HID": []}
        self.all = {"USB": [HUB, KBD], "HID": [STALE]}
        self.parents = {NEW_HID: NEW_MI, NEW_MI: NEW}

    def device_ids(self, enumerator, present_only=True):
        source = self.present if present_only else self.all
        return list(source.get(enumerator, []))

    def locate(self, instance_id):
        return instance_id

    def parent(self, node):
        return self.parents.get(node)

    def instance_id(self, node):
        return node


class TestWindowsPolicy(unittest.TestCase):

    def setUp(self):
        self.reg = wp.MemoryRegistry()

    def test_enable_blocking_values(self):
        wp.enable_blocking(self.reg)
        values = self.reg.read_values(wp.POLICY_KEY)
        self.assertEqual(values["AllowDenyLayered"], 1)
        self.assertEqual(values["DenyDeviceClasses"], 1)
        self.assertEqual(values["AllowAdminInstall"], 0)
        self.assertEqual(values["DenyDeviceClassesRetroactive"], 0)
        classes = self.reg.read_values(wp.DENY_CLASSES_KEY)
        self.assertIn(wp.DENY_CLASSES["Keyboard"], classes.values())
        self.assertEqual(sorted(classes), [str(i) for i in
                                           range(1, len(classes) + 1)])
        self.assertTrue(wp.blocking_enabled(self.reg))

    def test_allow_list_numbering_and_dedup(self):
        wp.add_allowed_ids(self.reg, [KBD, HUB])
        added = wp.add_allowed_ids(self.reg, [KBD.lower(), NEW])
        self.assertEqual(added, [NEW])
        self.assertEqual(wp.allowed_ids(self.reg), [KBD, HUB, NEW])
        self.assertEqual(self.reg.read_values(wp.POLICY_KEY)
                         ["AllowInstanceIDs"], 1)

    def test_remove_renumbers(self):
        wp.add_allowed_ids(self.reg, [KBD, HUB, NEW])
        wp.remove_allowed_ids(self.reg, [HUB])
        self.assertEqual(self.reg.read_values(wp.ALLOW_IDS_KEY),
                         {"1": KBD, "2": NEW})

    def test_malformed_id_refused(self):
        with self.assertRaises(ValueError):
            wp.add_allowed_ids(self.reg, ['USB\\VID_1&PID_2\\x" & calc'])

    def test_recover_removes_everything(self):
        wp.enable_blocking(self.reg)
        wp.add_allowed_ids(self.reg, [KBD])
        wp.remove_policy(self.reg)
        self.assertEqual(self.reg.keys, {})


class TestWindowsEnforcer(unittest.TestCase):

    def setUp(self):
        self.reg = wp.MemoryRegistry()
        self.cm = FakeCfgMgr()
        self.calls = []
        self.enforcer = WindowsPolicyEnforcer(
            registry=self.reg, cfgmgr=self.cm,
            runner=lambda *args: self.calls.append(args) or (0, ""))

    def test_bootstrap_trusts_present_and_removes_stale(self):
        self.enforcer.bootstrap()
        self.assertEqual(set(wp.allowed_ids(self.reg)), {HUB, KBD})
        self.assertIn(("/remove-device", STALE), self.calls)
        self.assertTrue(wp.blocking_enabled(self.reg))

    def test_bootstrap_refuses_with_nothing_attached(self):
        self.cm.present = {"USB": [], "HID": []}
        with self.assertRaises(EnforcementError):
            self.enforcer.bootstrap()
        self.assertFalse(wp.blocking_enabled(self.reg))

    def test_allow_adds_parent_interfaces_and_hid_children(self):
        self.cm.present["HID"] = [NEW_HID]
        device = {"instance_id": NEW, "child_instance_ids": [NEW_MI]}
        approved = self.enforcer.allow(device, wait_children_s=0.6)
        self.assertIn(NEW_HID, approved)
        self.assertEqual(set(wp.allowed_ids(self.reg)),
                         {NEW, NEW_MI, NEW_HID})
        self.assertIn(("/scan-devices", "/instanceid", NEW), self.calls)

    def test_args_are_a_list_not_a_shell_string(self):
        self.enforcer.allow({"instance_id": NEW}, wait_children_s=0)
        for call in self.calls:
            self.assertIsInstance(call, tuple)

    def test_dry_run_changes_nothing(self):
        enforcer = WindowsPolicyEnforcer(dry_run=True, cfgmgr=self.cm,
                                         runner=lambda *a: self.fail("ran"))
        enforcer.bootstrap()
        self.assertTrue(all(a.startswith("DRY-RUN") for a in enforcer.actions))
        self.assertEqual(enforcer.registry.keys, {})


class TestLinuxEnforcer(unittest.TestCase):

    def setUp(self):
        self.sysfs = Path(tempfile.mkdtemp())
        for name in ("usb1", "usb2", "1-2"):
            (self.sysfs / name).mkdir()
        for root in ("usb1", "usb2"):
            (self.sysfs / root / "authorized_default").write_text("1")
        (self.sysfs / "1-2" / "authorized").write_text("0")
        self.enforcer = LinuxSysfsEnforcer(sysfs=self.sysfs)

    def test_bootstrap_and_status(self):
        self.enforcer.bootstrap()
        self.assertEqual((self.sysfs / "usb1" / "authorized_default")
                         .read_text(), "0")
        self.assertTrue(self.enforcer.status()["blocking_enabled"])

    def test_allow_device(self):
        self.enforcer.allow({"port_path": "1-2"})
        self.assertEqual((self.sysfs / "1-2" / "authorized").read_text(), "1")

    def test_path_traversal_refused(self):
        for bad in ("../../etc", "1-2/../../x", None, "usb1"):
            with self.assertRaises(EnforcementError):
                self.enforcer.allow({"port_path": bad})

    def test_recover(self):
        self.enforcer.bootstrap()
        self.enforcer.recover()
        self.assertFalse(self.enforcer.status()["blocking_enabled"])


if __name__ == "__main__":
    unittest.main()
