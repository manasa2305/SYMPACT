
import json
import tempfile
import unittest
from pathlib import Path

from analyzer.audit import AUDIT_FIELDS, build_event, log_audit_event
from analyzer.gate_workflow import (
    APPROVED,
    BLOCKED_HIGH_RISK,
    BLOCKED_SUSPICIOUS,
    REJECTED,
    UNRESOLVED,
    GateWorkflow,
    default_evidence,
    load_identity_file,
)
from analyzer.usb_identity import compute_fingerprint
from hardware.usb_gate import (
    BLOCKED,
    ENABLED,
    MODE_HARDWARE,
    MODE_MOCK,
    GateConfig,
    UsbGate,
)
from tests.fakes import FakePico, FakeSerial, SerialFactory

DIGISPARK = {
    "vendor_id": "16d0",
    "product_id": "0753",
    "manufacturer": "digistump.com",
    "product": "Digispark",
}
DIGISPARK["fingerprint"] = compute_fingerprint(DIGISPARK)


class Harness:
    """A workflow wired to a fake Pico, recording prompts and audit events."""

    def __init__(self, answers=(), baseline=None, pico=None, ports=None,
                 evidence=default_evidence, mode=MODE_HARDWARE):
        self.pico = pico or FakePico()
        self.ports = ports or [FakeSerial(self.pico)]
        self.factory = SerialFactory(*self.ports)
        config = GateConfig(mode=mode, port="FAKE_PORT", open_delay=0)
        self.gate = UsbGate(config, serial_factory=self.factory,
                            sleep=lambda s: None)
        self.answers = list(answers)
        self.prompts = []
        self.events = []
        self.registered = []
        self.workflow = GateWorkflow(
            self.gate,
            baseline={} if baseline is None else baseline,
            ask=self.ask,
            out=lambda *a: None,
            audit=lambda event, **f: self.events.append(build_event(event, **f)),
            register=lambda device, baseline: self.registered.append(device),
            evidence=evidence,
        )

    def ask(self, prompt):
        self.prompts.append(prompt)
        return self.answers.pop(0) if self.answers else ""

    def written(self):
        return self.factory.all_written()


def risky(**flags):
    def evidence(device, identity_status):
        result = default_evidence(device, identity_status)
        result.update(flags)
        return result
    return evidence


class WorkflowTests(unittest.TestCase):
    def test_startup_requests_blocked(self):
        h = Harness()
        status = h.workflow.start()
        self.assertEqual(h.written()[0], b"BLOCK\n")
        self.assertEqual(status.state, BLOCKED)
        self.assertEqual(h.events[0]["event"], "STARTUP_BLOCK")
        self.assertEqual(h.events[0]["requested_state"], BLOCKED)

    def test_unknown_device_without_answer_stays_blocked(self):
        h = Harness(answers=[""])
        h.workflow.start()
        result = h.workflow.evaluate(DIGISPARK)
        self.assertEqual(result["decision"], REJECTED)
        self.assertFalse(result["connected"])
        self.assertEqual(h.gate.get_gate_status().state, BLOCKED)
        self.assertNotIn(b"APPROVE\n", h.written())
        self.assertEqual(h.registered, [])

    def test_explicit_rejection_stays_blocked(self):
        for answer in ("no", "reject", "yes", "y", "approve it", "APPROVE!"):
            with self.subTest(answer=answer):
                h = Harness(answers=[answer])
                h.workflow.start()
                result = h.workflow.evaluate(DIGISPARK)
                self.assertEqual(result["decision"], REJECTED)
                self.assertNotIn(b"APPROVE\n", h.written())
                self.assertEqual(h.pico.gate.pin.value(), 0)

    def test_high_risk_device_stays_blocked_without_prompt(self):
        h = Harness(answers=["approve"],
                    evidence=risky(unexpected_hid=True, automatic_input=True,
                                   suspicious_process=True))
        h.workflow.start()
        result = h.workflow.evaluate(DIGISPARK)
        self.assertEqual(result["decision"], BLOCKED_HIGH_RISK)
        self.assertEqual(h.prompts, [])
        self.assertNotIn(b"APPROVE\n", h.written())

    def test_suspicious_device_stays_blocked_without_prompt(self):
        h = Harness(answers=["approve"], evidence=risky(automatic_input=True))
        h.workflow.start()
        result = h.workflow.evaluate(DIGISPARK)
        self.assertEqual(result["decision"], BLOCKED_SUSPICIOUS)
        self.assertEqual(h.prompts, [])
        self.assertNotIn(b"APPROVE\n", h.written())

    def test_explicit_approval_requests_enablement(self):
        h = Harness(answers=["approve"])
        h.workflow.start()
        result = h.workflow.evaluate(DIGISPARK)

        self.assertEqual(result["decision"], APPROVED)
        self.assertTrue(result["connected"])
        self.assertEqual(h.written(), [b"BLOCK\n", b"STATUS\n", b"APPROVE\n"])
        self.assertEqual(h.gate.get_gate_status().state, ENABLED)
        self.assertTrue(h.gate.get_gate_status().hardware_confirmed)
        self.assertEqual(h.registered, [DIGISPARK])

    def test_known_device_is_not_auto_approved(self):
        baseline = {"16d0:0753": DIGISPARK["fingerprint"]}
        h = Harness(answers=["no"], baseline=baseline)
        h.workflow.start()
        result = h.workflow.evaluate(DIGISPARK)

        self.assertEqual(result["identity_check"]["status"], "KNOWN_DEVICE")
        self.assertEqual(len(h.prompts), 1)
        self.assertEqual(result["decision"], REJECTED)
        self.assertNotIn(b"APPROVE\n", h.written())

    def test_device_without_identity_is_unresolved(self):
        h = Harness(answers=["approve"])
        h.workflow.start()
        for device in (None, {}, {"error": "access denied"},
                       {"vendor_id": "16d0", "product_id": "0753"}):
            with self.subTest(device=device):
                result = h.workflow.evaluate(device)
                self.assertEqual(result["decision"], UNRESOLVED)
        self.assertEqual(h.prompts, [])
        self.assertNotIn(b"APPROVE\n", h.written())

    def test_unconfirmed_gate_blocks_decision(self):
        h = Harness(answers=["approve"], ports=[FakeSerial(silent=True)])
        status = h.workflow.start()
        self.assertEqual(status.state, "UNKNOWN")

        result = h.workflow.evaluate(DIGISPARK)
        self.assertEqual(result["decision"], UNRESOLVED)
        self.assertEqual(h.prompts, [])
        self.assertNotIn(b"APPROVE\n", h.written())
        self.assertIn("RECOVERY", [e["event"] for e in h.events])

    def test_approve_timeout_triggers_recovery_to_blocked(self):
        pico = FakePico()
        port = FakeSerial(pico)
        h = Harness(answers=["approve"], pico=pico, ports=[port])
        h.workflow.start()

        original_write = port.write

        def silent_on_approve(data):
            # The Pico stops answering exactly when APPROVE is sent.
            port.silent = data == b"APPROVE\n"
            original_write(data)
            port.silent = False

        port.write = silent_on_approve
        result = h.workflow.evaluate(DIGISPARK)

        self.assertFalse(result["connected"])
        self.assertEqual(h.gate.get_gate_status().state, BLOCKED)
        self.assertEqual(h.written()[-1], b"BLOCK\n")
        approve_event = [e for e in h.events if e["event"] == "APPROVE_REQUEST"][0]
        self.assertEqual(approve_event["resulting_state"], "UNKNOWN")
        self.assertIn("TIMEOUT", approve_event["error"])

    def test_pico_reset_triggers_recovery(self):
        pico = FakePico(boot_id="11111111")
        h = Harness(answers=["approve"], pico=pico)
        h.workflow.start()

        pico.boot("22222222")
        result = h.workflow.evaluate(DIGISPARK)

        self.assertFalse(result["connected"])
        self.assertEqual(h.gate.get_gate_status().state, BLOCKED)
        self.assertEqual(h.gate.get_gate_status().boot_id, "22222222")
        events = [e["event"] for e in h.events]
        self.assertIn("RECOVERY", events)
        self.assertNotIn(b"APPROVE\n", h.written())  # caught before APPROVE
        self.assertNotIn(1, h.pico.gate.pin.history)

    def test_mock_mode_approval_is_simulated(self):
        h = Harness(answers=["approve"], mode=MODE_MOCK)
        h.workflow.start()
        result = h.workflow.evaluate(DIGISPARK)
        self.assertTrue(result["connected"])
        self.assertTrue(result["gate"]["simulated"])
        self.assertFalse(result["gate"]["hardware_confirmed"])
        self.assertTrue(all(e["hardware_confirmed"] is False for e in h.events))
        self.assertEqual(h.factory.opened, [])


class AuditTests(unittest.TestCase):
    def test_events_contain_required_fields(self):
        h = Harness(answers=["approve"])
        h.workflow.start()
        h.workflow.evaluate(DIGISPARK)

        for event in h.events:
            self.assertEqual(set(event), set(AUDIT_FIELDS))
            self.assertTrue(event["timestamp"].endswith("+00:00"))

        approve = [e for e in h.events if e["event"] == "APPROVE_REQUEST"][0]
        self.assertEqual(approve["device_id"], "16d0:0753")
        self.assertEqual(approve["fingerprint"], DIGISPARK["fingerprint"])
        self.assertEqual(approve["previous_state"], BLOCKED)
        self.assertEqual(approve["requested_state"], ENABLED)
        self.assertEqual(approve["resulting_state"], ENABLED)
        self.assertEqual(approve["trust_decision"], APPROVED)
        self.assertEqual(approve["risk_score"], 0)
        self.assertEqual(approve["gate_ack"], "GATE_ENABLED:HW:1a2b3c4d")
        self.assertFalse(approve["simulated"])
        self.assertTrue(approve["hardware_confirmed"])
        self.assertIsNone(approve["error"])

    def test_audit_log_written_as_json_lines_without_extra_data(self):
        device = dict(DIGISPARK)
        device["manufacturer"] = "evil\x1b[2J\nINJECTED"
        device["typed_text"] = "password123"

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit_log.jsonl"
            log_audit_event("TEST", path=path, device=device,
                            error="bad\nline\x1b[0m")
            log_audit_event("TEST2", path=path)
            lines = path.read_text(encoding="utf-8").splitlines()

        self.assertEqual(len(lines), 2)
        record = json.loads(lines[0])
        self.assertEqual(set(record), set(AUDIT_FIELDS))
        self.assertNotIn("password123", lines[0])
        self.assertNotIn("evil", lines[0])
        self.assertEqual(record["error"], "badline[0m")


class IdentityFileTests(unittest.TestCase):
    def test_identity_file_fingerprint_is_recomputed(self):
        exported = [dict(DIGISPARK, fingerprint="forged"), {"error": "x"}]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "device.json"
            path.write_text(json.dumps(exported), encoding="utf-8")
            devices = load_identity_file(path)
        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0]["fingerprint"], DIGISPARK["fingerprint"])


if __name__ == "__main__":
    unittest.main()
