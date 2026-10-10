
# Runs the MicroPython firmware logic under CPython with a fake machine.Pin.

import io
import unittest
from unittest import mock

from tests.fakes import FakePin, load_firmware

BOOT = "1a2b3c4d"


class FirmwareTests(unittest.TestCase):
    def setUp(self):
        self.fw = load_firmware()

    def make_gate(self, installed=True, active_high=True):
        return self.fw.Gate(installed, 15, active_high, pin_class=FakePin)

    def test_active_high_initialises_low_and_never_drives_high(self):
        gate = self.make_gate(active_high=True)
        self.assertEqual(gate.pin.history[0], 0)  # set before driving
        self.assertNotIn(1, gate.pin.history)
        self.assertEqual(gate.state, self.fw.BLOCKED)

    def test_active_low_initialises_high(self):
        gate = self.make_gate(active_high=False)
        self.assertEqual(gate.pin.history[0], 1)
        self.assertNotIn(0, gate.pin.history)
        reply = self.fw.handle_command("APPROVE", gate, BOOT)
        self.assertEqual(reply, "GATE_ENABLED:HW:" + BOOT)
        self.assertEqual(gate.pin.value(), 0)

    def test_simulation_mode_never_touches_gpio(self):
        gate = self.make_gate(installed=False)
        self.assertIsNone(gate.pin)
        self.assertEqual(FakePin.instances, [])
        self.assertEqual(self.fw.handle_command("BLOCK", gate, BOOT),
                         "GATE_BLOCKED:SIM:" + BOOT)
        self.assertEqual(self.fw.handle_command("APPROVE", gate, BOOT),
                         "ERROR:APPROVE_REFUSED_NO_HARDWARE:SIM:" + BOOT)
        self.assertEqual(gate.state, self.fw.BLOCKED)

    def test_status_and_block_replies(self):
        gate = self.make_gate()
        self.assertEqual(self.fw.handle_command("STATUS", gate, BOOT),
                         "STATUS:BLOCKED:HW:" + BOOT)
        self.fw.handle_command("APPROVE", gate, BOOT)
        self.assertEqual(self.fw.handle_command("STATUS", gate, BOOT),
                         "STATUS:ENABLED:HW:" + BOOT)
        self.assertEqual(self.fw.handle_command("BLOCK", gate, BOOT),
                         "GATE_BLOCKED:HW:" + BOOT)
        self.assertEqual(gate.pin.value(), 0)

    def test_invalid_commands_never_enable(self):
        gate = self.make_gate()
        for command in ("approve", "Approve", "APPROVE ", " APPROVE",
                        "APPROVED", "APPROVE\x00", "SAFE", "ENABLE", "ALLOW",
                        "TESTING", "UNTRUSTED", "1", "\x03", "APPROVEBLOCK"):
            with self.subTest(command=command):
                reply = self.fw.handle_command(command, gate, BOOT)
                self.assertEqual(reply, "ERROR:UNKNOWN_COMMAND:HW:" + BOOT)
                self.assertEqual(gate.state, self.fw.BLOCKED)
        self.assertNotIn(1, gate.pin.history)

    def test_approve_requires_blocked_state(self):
        gate = self.make_gate()
        self.fw.handle_command("APPROVE", gate, BOOT)
        self.assertEqual(self.fw.handle_command("APPROVE", gate, BOOT),
                         "ERROR:APPROVE_REFUSED_NOT_BLOCKED:HW:" + BOOT)

    def test_readback_failure_reports_unknown(self):
        gate = self.make_gate()
        gate.pin.stuck_at = 0  # output cannot reach the enabled level
        self.assertEqual(self.fw.handle_command("APPROVE", gate, BOOT),
                         "GATE_UNKNOWN:HW:" + BOOT)
        self.assertEqual(gate.state, self.fw.UNKNOWN)
        self.assertEqual(gate.pin.history[-1], 0)  # driven back off

        gate.pin.stuck_at = 1
        self.assertEqual(self.fw.handle_command("BLOCK", gate, BOOT),
                         "GATE_UNKNOWN:HW:" + BOOT)

    def test_serve_handles_lines_and_rejects_long_input(self):
        gate = self.make_gate()
        replies = []
        stream = io.StringIO(
            "STATUS\r\n" + "APPROVE" * 5 + "\n" + "\n\nBLOCK\n"
        )
        self.fw.serve(stream, gate, BOOT, replies.append, max_commands=3)
        self.assertEqual(replies, [
            "STATUS:BLOCKED:HW:" + BOOT,
            "ERROR:LINE_TOO_LONG:HW:" + BOOT,
            "GATE_BLOCKED:HW:" + BOOT,
        ])
        self.assertNotIn(1, gate.pin.history)

    def test_main_blocks_gate_when_interrupted(self):
        self.fw.GATE_HARDWARE_INSTALLED = True

        def enable_then_interrupt(stream, gate, boot_id, write):
            self.fw.handle_command("APPROVE", gate, boot_id)
            raise KeyboardInterrupt

        printed = []
        with mock.patch.object(self.fw, "serve", enable_then_interrupt), \
                mock.patch("builtins.print", printed.append):
            with self.assertRaises(KeyboardInterrupt):
                self.fw.main()

        gate_pin = [p for p in FakePin.instances if p.pin_id == 15][0]
        self.assertEqual(gate_pin.value(), 0)
        self.assertTrue(printed[0].startswith("SYMPACT_GATE_READY:BLOCKED:HW:"))

    def test_boot_id_format(self):
        boot = self.fw.make_boot_id()
        self.assertEqual(len(boot), 8)
        int(boot, 16)


if __name__ == "__main__":
    unittest.main()
