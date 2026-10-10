
import unittest

from hardware.usb_gate import (
    BLOCKED,
    CONFIRM_HARDWARE,
    ENABLED,
    MODE_HARDWARE,
    MODE_MOCK,
    UNKNOWN,
    Approval,
    GateConfig,
    UsbGate,
    parse_reply,
)
from tests.fakes import FakePico, FakeSerial, SerialFactory

HW_CONFIG = GateConfig(mode=MODE_HARDWARE, port="FAKE_PORT", open_delay=0)
APPROVAL = Approval(device_id="16d0:0753", fingerprint="abc123")


def hardware_gate(*ports):
    factory = SerialFactory(*ports)
    return UsbGate(HW_CONFIG, serial_factory=factory, sleep=lambda s: None), factory


class MockModeTests(unittest.TestCase):
    def test_mock_defaults_to_simulated_blocked(self):
        gate = UsbGate(GateConfig(mode=MODE_MOCK))
        status = gate.get_gate_status()
        self.assertEqual(status.state, BLOCKED)
        self.assertTrue(status.simulated)
        self.assertFalse(status.hardware_confirmed)
        self.assertFalse(status.physically_blocked)

    def test_mock_never_reports_hardware_confirmation(self):
        gate = UsbGate(GateConfig(mode=MODE_MOCK))
        for status in (gate.block_usb(), gate.allow_usb(APPROVAL),
                       gate.block_usb(), gate.recover(), gate.refresh_status()):
            self.assertTrue(status.simulated)
            self.assertFalse(status.hardware_confirmed)
            self.assertFalse(status.physically_blocked)
            self.assertNotEqual(status.confirmation, CONFIRM_HARDWARE)
        self.assertFalse(gate.is_hardware_connected())

    def test_mock_still_requires_explicit_approval(self):
        gate = UsbGate(GateConfig(mode=MODE_MOCK))
        status = gate.allow_usb(True)
        self.assertEqual(status.state, BLOCKED)
        self.assertIn("APPROVAL_REQUIRED", status.error)


class HardwareModeTests(unittest.TestCase):
    def test_starts_unknown_and_startup_requests_block(self):
        pico = FakePico()
        port = FakeSerial(pico)
        gate, _ = hardware_gate(port)

        self.assertEqual(gate.get_gate_status().state, UNKNOWN)
        self.assertEqual(gate.get_gate_status().requested_state, BLOCKED)

        status = gate.initialize()
        self.assertEqual(port.written[0], b"BLOCK\n")
        self.assertEqual(status.state, BLOCKED)
        self.assertTrue(status.hardware_confirmed)
        self.assertTrue(status.physically_blocked)
        self.assertEqual(status.acknowledgement, "GATE_BLOCKED:HW:1a2b3c4d")
        self.assertTrue(gate.is_hardware_connected())

    def test_explicit_approval_enables_gate(self):
        pico = FakePico()
        gate, _ = hardware_gate(FakeSerial(pico))
        gate.initialize()

        status = gate.allow_usb(APPROVAL)
        self.assertEqual(status.state, ENABLED)
        self.assertTrue(status.hardware_confirmed)
        self.assertEqual(pico.gate.pin.value(), 1)

    def test_serial_timeout_gives_unknown_not_confirmation(self):
        port = FakeSerial(silent=True)
        gate, _ = hardware_gate(port)
        status = gate.block_usb()

        self.assertEqual(status.state, UNKNOWN)
        self.assertTrue(status.needs_recovery)
        self.assertFalse(status.hardware_confirmed)
        self.assertFalse(status.physically_blocked)
        self.assertTrue(status.error.startswith("TIMEOUT"))
        self.assertTrue(port.closed)

    def test_invalid_responses_give_unknown(self):
        bad_replies = [
            b"garbage\r\n",
            b">>> BLOCK\r\n",                      # MicroPython REPL echo
            b"GATE_BLOCKED\r\n",                   # missing mode / boot id
            b"GATE_BLOCKED:HW:zzzzzzzz\r\n",
            b"GATE_BLOCKED:HW:1a2b3c4d:extra\r\n",
            b"\xff\xfeGATE_BLOCKED:HW:1a2b3c4d\r\n",
            b"GATE_ENABLED:HW:1a2b3c4d\r\n",       # wrong ack for BLOCK
            b"GATE_UNKNOWN:HW:1a2b3c4d\r\n",
            b"ERROR:UNKNOWN_COMMAND:HW:1a2b3c4d\r\n",
        ]
        for reply in bad_replies:
            with self.subTest(reply=reply):
                gate, _ = hardware_gate(FakeSerial(scripted=[[reply]]))
                status = gate.block_usb()
                self.assertEqual(status.state, UNKNOWN)
                self.assertTrue(status.needs_recovery)
                self.assertFalse(status.hardware_confirmed)

    def test_invalid_response_error_does_not_contain_raw_bytes(self):
        gate, _ = hardware_gate(FakeSerial(scripted=[[b"secret-ish text\r\n"]]))
        status = gate.block_usb()
        self.assertNotIn("secret", status.error)

    def test_disconnect_marks_unknown_and_recovery_reconnects(self):
        pico = FakePico()
        first = FakeSerial(pico)
        second = FakeSerial(pico)
        gate, factory = hardware_gate(first, second)
        gate.initialize()

        first.write_error = OSError("device disconnected")
        status = gate.block_usb()
        self.assertEqual(status.state, UNKNOWN)
        self.assertTrue(status.needs_recovery)
        self.assertIn("SERIAL_ERROR", status.error)
        self.assertFalse(gate.is_hardware_connected())

        status = gate.recover()
        self.assertEqual(status.state, BLOCKED)
        self.assertTrue(status.hardware_confirmed)
        self.assertEqual(len(factory.opened), 2)
        self.assertEqual(second.written, [b"BLOCK\n"])

    def test_read_error_marks_unknown(self):
        port = FakeSerial(FakePico())
        port.read_error = OSError("read failed")
        gate, _ = hardware_gate(port)
        self.assertEqual(gate.block_usb().state, UNKNOWN)

    def test_open_failure_marks_unknown(self):
        gate, _ = hardware_gate()  # factory has no ports: open raises
        status = gate.initialize()
        self.assertEqual(status.state, UNKNOWN)
        self.assertIn("SERIAL_ERROR", status.error)

    def test_pico_reset_is_detected_and_recovered(self):
        pico = FakePico(boot_id="11111111")
        gate, _ = hardware_gate(FakeSerial(pico))
        gate.initialize()
        gate.allow_usb(APPROVAL)

        pico.boot("22222222")  # power glitch / reset
        status = gate.refresh_status()
        self.assertEqual(status.state, UNKNOWN)
        self.assertIn("PICO_RESET_DETECTED", status.error)

        # Approval is refused until recovery.
        self.assertEqual(gate.allow_usb(APPROVAL).state, UNKNOWN)

        status = gate.recover()
        self.assertEqual(status.state, BLOCKED)
        self.assertEqual(status.boot_id, "22222222")

    def test_reset_banner_during_command_is_detected(self):
        pico = FakePico(boot_id="11111111")
        port = FakeSerial(pico)
        gate, _ = hardware_gate(port)
        gate.initialize()

        port.scripted = [[
            "SYMPACT_GATE_READY:BLOCKED:HW:33333333\r\n",
            "GATE_BLOCKED:HW:33333333\r\n",
        ]]
        status = gate.block_usb()
        self.assertEqual(status.state, UNKNOWN)
        self.assertIn("PICO_RESET_DETECTED", status.error)

    def test_banner_on_first_contact_is_accepted(self):
        port = FakeSerial(scripted=[[
            "SYMPACT_GATE_READY:BLOCKED:HW:44444444\r\n",
            "GATE_BLOCKED:HW:44444444\r\n",
        ]])
        gate, _ = hardware_gate(port)
        self.assertEqual(gate.block_usb().state, BLOCKED)

    def test_invalid_approvals_never_send_approve(self):
        pico = FakePico()
        port = FakeSerial(pico)
        gate, _ = hardware_gate(port)
        gate.initialize()

        for bad in (None, True, "APPROVE", {"decision": "APPROVED"},
                    Approval(device_id="x", fingerprint="y", decision="REJECTED"),
                    Approval(device_id="", fingerprint="y"),
                    Approval(device_id="x", fingerprint="")):
            with self.subTest(approval=bad):
                status = gate.allow_usb(bad)
                self.assertEqual(status.state, BLOCKED)
                self.assertIn("APPROVAL_REQUIRED", status.error)

        self.assertNotIn(b"APPROVE\n", port.written)
        self.assertNotIn(1, pico.gate.pin.history)

    def test_approval_refused_while_unknown(self):
        port = FakeSerial(silent=True)
        gate, _ = hardware_gate(port)
        gate.block_usb()

        status = gate.allow_usb(APPROVAL)
        self.assertEqual(status.state, UNKNOWN)
        self.assertIn("GATE_NOT_BLOCKED", status.error)
        self.assertNotIn(b"APPROVE\n", port.written)

    def test_approval_refused_before_initialization(self):
        port = FakeSerial(FakePico())
        gate, _ = hardware_gate(port)
        self.assertEqual(gate.allow_usb(APPROVAL).state, UNKNOWN)
        self.assertEqual(port.written, [])

    def test_firmware_in_simulation_mode_is_not_confirmation(self):
        pico = FakePico(installed=False)
        gate, _ = hardware_gate(FakeSerial(pico))
        status = gate.initialize()

        self.assertEqual(status.state, UNKNOWN)
        self.assertFalse(status.hardware_confirmed)
        self.assertIn("FIRMWARE_SIMULATION_MODE", status.error)
        self.assertFalse(gate.is_hardware_connected())

    def test_pico_error_reply_to_approve_gives_unknown(self):
        pico = FakePico()
        port = FakeSerial(pico)
        gate, _ = hardware_gate(port)
        gate.initialize()

        port.scripted = [["ERROR:APPROVE_REFUSED_NOT_BLOCKED:HW:1a2b3c4d\r\n"]]
        status = gate.allow_usb(APPROVAL)
        self.assertEqual(status.state, UNKNOWN)
        self.assertIn("PICO_ERROR", status.error)

    def test_missing_serial_port_gives_unknown(self):
        gate = UsbGate(GateConfig(mode=MODE_HARDWARE, port=None))
        status = gate.initialize()
        self.assertEqual(status.state, UNKNOWN)
        self.assertIn("NO_SERIAL_PORT_CONFIGURED", status.error)

    def test_status_is_read_only_and_detects_mismatch(self):
        pico = FakePico()
        port = FakeSerial(pico)
        gate, _ = hardware_gate(port)

        status = gate.refresh_status()  # first contact adopts Pico state
        self.assertEqual(port.written, [b"STATUS\n"])
        self.assertEqual(status.state, BLOCKED)
        self.assertTrue(status.hardware_confirmed)

        pico.gate.enable()  # state changed behind the host's back
        status = gate.refresh_status()
        self.assertEqual(status.state, UNKNOWN)
        self.assertIn("STATE_MISMATCH", status.error)
        self.assertNotIn(b"BLOCK\n", port.written)


class ConfigAndParserTests(unittest.TestCase):
    def test_config_defaults_to_mock(self):
        config = GateConfig.from_env({})
        self.assertEqual(config.mode, MODE_MOCK)
        self.assertIsNone(config.port)

    def test_config_reads_hardware_settings(self):
        config = GateConfig.from_env({
            "SYMPACT_GATE_MODE": "hardware",
            "SYMPACT_SERIAL_PORT": "COM7",
            "SYMPACT_SERIAL_TIMEOUT": "0.5",
        })
        self.assertEqual(config.mode, MODE_HARDWARE)
        self.assertEqual(config.port, "COM7")
        self.assertEqual(config.timeout, 0.5)

    def test_config_rejects_unknown_mode(self):
        with self.assertRaises(ValueError):
            GateConfig.from_env({"SYMPACT_GATE_MODE": "off"})

    def test_parse_reply(self):
        self.assertEqual(parse_reply(b"STATUS:ENABLED:HW:0badf00d\r\n")["detail"],
                         ENABLED)
        self.assertIsNone(parse_reply("STATUS:SAFE:HW:0badf00d"))
        self.assertIsNone(parse_reply("STATUS:HW:0badf00d"))
        self.assertIsNone(parse_reply("GATE_BLOCKED:BLOCKED:HW:0badf00d"))
        self.assertIsNone(parse_reply("gate_blocked:hw:0badf00d"))


if __name__ == "__main__":
    unittest.main()
