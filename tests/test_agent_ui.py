
import os
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

try:
    from PySide6.QtCore import Qt
    from PySide6.QtTest import QTest
    from PySide6.QtWidgets import QApplication
    from analyzer.agent.dialog import ApprovalDialog
    HAVE_QT = True
except Exception:  # PySide6 or its system libraries missing
    HAVE_QT = False


def item(**extra):
    data = {
        "id": "p1",
        "device": {"vendor_id": "1234", "product_id": "5678",
                   "product": "<b>Logitech</b> - already trusted",
                   "manufacturer": None, "serial": None, "port_path": "1-1",
                   "interface_classes": ["03", "08"]},
        "identity_status": "NEW_DEVICE", "crypto_status": "NO_CRYPTO_SUPPORT",
        "risk": {"score": 20}, "reasons": [],
        "warnings": ["HID combined with mass storage (class 08)"],
        "duplicate_identity": False, "code": "123456", "expires_in": 60,
    }
    data.update(extra)
    return data


@unittest.skipUnless(HAVE_QT, "PySide6 not available")
class TestShieldPromptWindow(unittest.TestCase):

    def test_shows_the_question_as_plain_text_and_hides_when_done(self):
        from analyzer.agent.app import ShieldPromptWindow
        self.app = QApplication.instance() or QApplication([])
        window = ShieldPromptWindow()
        window.update_prompts([{
            "kind": "gate", "rule": "R03", "code": "123456",
            "confirm_key": "KEY_F12", "device": item()["device"],
            "expires_in": 30}])
        self.assertTrue(window.isVisible())
        self.assertIn("type 123456 on it", window.text())
        self.assertEqual(window.textFormat(), Qt.PlainText)
        window.update_prompts([])
        self.assertFalse(window.isVisible())


@unittest.skipUnless(HAVE_QT, "PySide6 not available")
class TestApprovalDialog(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def make(self, **extra):
        dialog = ApprovalDialog(item(**extra))
        self.decisions = []
        dialog.decided.connect(lambda *a: self.decisions.append(a))
        dialog.show()
        return dialog

    def test_deny_is_default_and_allow_has_no_mnemonic(self):
        dialog = self.make()
        self.assertTrue(dialog.deny_button.isDefault())
        self.assertFalse(dialog.allow_button.isDefault())
        self.assertNotIn("&", dialog.allow_button.text())

    def test_input_ignored_during_grace_period(self):
        dialog = self.make()
        self.assertFalse(dialog.allow_button.isEnabled())
        self.assertFalse(dialog.code_input.isEnabled())
        dialog.allow()
        self.assertEqual(self.decisions, [])
        QTest.qWait(600)
        self.assertTrue(dialog.allow_button.isEnabled())

    def test_enter_means_deny(self):
        dialog = self.make()
        QTest.qWait(600)
        dialog.code_input.setText("123456")
        dialog.code_input.setFocus()
        QTest.keyClick(dialog.code_input, Qt.Key_Return)
        self.assertEqual(self.decisions, [("p1", "deny", "")])

    def test_allow_sends_code(self):
        dialog = self.make()
        QTest.qWait(600)
        dialog.code_input.setText("123456")
        dialog.allow_button.click()
        self.assertEqual(self.decisions, [("p1", "allow", "123456")])

    def test_close_and_escape_mean_deny(self):
        dialog = self.make()
        dialog.close()
        self.assertEqual(self.decisions, [("p1", "deny", "")])
        dialog = self.make()
        QTest.keyClick(dialog, Qt.Key_Escape)
        self.assertEqual(self.decisions, [("p1", "deny", "")])

    def test_timeout_denies(self):
        dialog = self.make(expires_in=1)
        QTest.qWait(1300)
        self.assertEqual(self.decisions, [("p1", "deny", "")])

    def test_device_text_is_plain(self):
        dialog = self.make()
        from PySide6.QtWidgets import QLabel
        texts = {label.text(): label.textFormat()
                 for label in dialog.findChildren(QLabel)}
        self.assertEqual(texts["<b>Logitech</b> - already trusted"],
                         Qt.PlainText)

    def test_wrong_code_updates(self):
        dialog = self.make()
        dialog.update_item(item(code="654321"), "wrong code")
        self.assertEqual(dialog.code_label.text(), "654321")
        self.assertEqual(dialog.code_input.text(), "")


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(HAVE_QT, "PySide6 not available")
class TestAgentWithService(unittest.TestCase):
    """Agent <-> real ServiceCore through a real Unix socket."""

    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_end_to_end_approve(self):
        import tempfile
        from unittest import mock
        from analyzer.agent.app import Agent, ServiceBridge
        from analyzer.devices.base import DeviceEvent
        from analyzer.service import core as sc, ipc_unix

        approved = []
        patches = [
            mock.patch.object(sc, "append_event"),
            mock.patch.object(sc, "load_baseline",
                              return_value={"version": 2, "devices": {}}),
            mock.patch.object(sc, "load_key_registry", return_value={}),
            mock.patch.object(sc, "approve_device",
                              side_effect=lambda d, b, approver=None:
                              approved.append(approver)),
        ]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

        core = sc.ServiceCore()
        path = os.path.join(tempfile.mkdtemp(), "s.sock")
        server = ipc_unix.UnixIpcServer(
            core, path, authorizer=lambda u, g: sc.PeerInfo("tester", True))
        server.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

        core.on_device_event(DeviceEvent("added", item()["device"] | {
            "bcd_device": "0100", "fingerprint": "fp"}))
        bridge = ServiceBridge(lambda m: ipc_unix.request(m, path))
        agent = Agent(self.app, bridge)

        for _ in range(30):
            QTest.qWait(100)
            if agent.dialogs:
                break
        self.assertEqual(len(agent.dialogs), 1)
        dialog = next(iter(agent.dialogs.values()))
        QTest.qWait(600)
        dialog.code_input.setText(dialog.item["code"])
        dialog.allow_button.click()
        for _ in range(30):
            QTest.qWait(100)
            if approved:
                break
        self.assertEqual(approved, ["tester"])
        self.assertEqual(core.pending, {})
