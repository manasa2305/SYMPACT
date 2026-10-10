
# SYMPACT - Gated USB Trust Workflow
#
# Decides whether the device on the gated USB port may be connected to the
# protected computer.
#
#   1. Request BLOCKED before anything else (start()).
#   2. Take the device identity collected BEFORE approval (see note below).
#   3. Compare it with the baseline.
#   4. Score it with the risk engine.
#   5. Ask the operator for an explicit decision (also for known devices).
#   6. Keep rejected, suspicious, high-risk or unresolved devices blocked.
#   7. Request gate enablement only after approval AND a confirmed BLOCKED gate.
#   8. Log every decision and gate acknowledgement.
#
# Pre-approval identity: while the gate is blocked the protected computer
# cannot enumerate the device, so its descriptors cannot be read through the
# gate. Identity must come from a SEPARATE, isolated USB-host test environment
# (a spare machine with nothing sensitive on it) that exports
# `python -m analyzer.usb_identity --json`. Plugging a BadUSB device into that
# machine exposes it to the payload, which is why it must be disposable.
# Matching descriptors never prove a device is safe: a Digispark can claim any
# VID/PID and strings.

import argparse
import json
import sys

from analyzer.audit import clean_text, device_identifier, log_audit_event
from analyzer.baseline import (
    approve_device,
    check_device,
    load_baseline,
    reject_device,
)
from analyzer.risk_engine import calculate_risk
from analyzer.usb_identity import compute_fingerprint
from hardware.usb_gate import (
    BLOCKED,
    ENABLED,
    MODE_MOCK,
    Approval,
    GateConfig,
    UsbGate,
)

APPROVED = "APPROVED"
REJECTED = "REJECTED"
BLOCKED_HIGH_RISK = "BLOCKED_HIGH_RISK"
BLOCKED_SUSPICIOUS = "BLOCKED_SUSPICIOUS"
UNRESOLVED = "UNRESOLVED"

APPROVAL_WORD = "approve"


def default_evidence(device, identity_status):
    """
    Evidence available before the device is connected. Behavioural indicators
    (automatic input, processes, network) are NOT measured by SYMPACT yet, so
    they are False here rather than guessed.
    """
    return {
        "unexpected_hid": False,
        "automatic_input": False,
        "identity_changed": identity_status == "IDENTITY_CHANGED",
        "suspicious_process": False,
        "unexpected_network": False,
    }


class GateWorkflow:
    def __init__(self, gate, baseline=None, ask=input, out=print,
                 audit=log_audit_event, register=approve_device,
                 evidence=default_evidence):
        self.gate = gate
        self.baseline = load_baseline() if baseline is None else baseline
        self.ask = ask
        self.out = out
        self.audit = audit
        self.register = register
        self.evidence = evidence

    # Step 1 ---------------------------------------------------------------
    def start(self):
        """Request BLOCKED at startup; try recovery once if that fails."""
        return self.ensure_blocked(event="STARTUP_BLOCK")

    def ensure_blocked(self, event="BLOCK", device=None, trust_decision=None,
                       risk_score=None):
        previous = self.gate.get_gate_status().state
        status = self.gate.block_usb()
        self._log_gate(event, previous, BLOCKED, status, device,
                       trust_decision, risk_score)

        if status.state != BLOCKED or status.needs_recovery:
            previous = status.state
            status = self.gate.recover()
            self._log_gate("RECOVERY", previous, BLOCKED, status, device,
                           trust_decision, risk_score)
        return status

    # Steps 2-8 ------------------------------------------------------------
    def evaluate(self, device):
        """Run the trust decision for one device. Returns a result dict."""
        status = self.gate.get_gate_status()
        if status.state != BLOCKED or status.needs_recovery:
            status = self.ensure_blocked(device=device)
        if status.state != BLOCKED or status.needs_recovery:
            return self._finish(device, UNRESOLVED, None, None, status,
                                "Gate is not in an acknowledged BLOCKED state.")

        if not device or "error" in device or not device.get("fingerprint"):
            return self._finish(device, UNRESOLVED, None, None, status,
                                "No usable identity for this device.")

        identity = check_device(device, self.baseline)
        risk = calculate_risk(self.evidence(device, identity["status"]))
        self._show_device(device, identity, risk, status)

        if risk["status"] == "HIGH_RISK":
            return self._finish(device, BLOCKED_HIGH_RISK, identity, risk,
                                status, "High risk: kept blocked.")
        if risk["status"] == "SUSPICIOUS":
            return self._finish(device, BLOCKED_SUSPICIOUS, identity, risk,
                                status, "Suspicious: kept blocked.")

        answer = self.ask(
            f"Type '{APPROVAL_WORD}' to connect this device. "
            "Anything else keeps it blocked: "
        )
        if answer.strip().lower() != APPROVAL_WORD:
            reject_device(device)
            return self._finish(device, REJECTED, identity, risk, status,
                                "Not approved: kept blocked.")

        if identity["status"] in ("NEW_DEVICE", "IDENTITY_CHANGED"):
            self.register(device, self.baseline)

        # Validation before enabling: ask the Pico (read-only STATUS) so that
        # a reset or state change is caught BEFORE APPROVE is sent.
        status = self.gate.refresh_status()
        if status.state != BLOCKED or status.needs_recovery:
            status = self.ensure_blocked(device=device, trust_decision=APPROVED,
                                         risk_score=risk["score"])
            return self._finish(device, UNRESOLVED, identity, risk, status,
                                "Gate state changed before enablement.")

        approval = Approval(
            device_id=device_identifier(device),
            fingerprint=device["fingerprint"],
        )
        previous = status.state
        status = self.gate.allow_usb(approval)
        self._log_gate("APPROVE_REQUEST", previous, ENABLED, status, device,
                       APPROVED, risk["score"])

        if status.state != ENABLED:
            # Enablement failed: do not assume anything, re-establish BLOCKED.
            status = self.ensure_blocked(event="BLOCK_AFTER_FAILED_APPROVE",
                                         device=device, trust_decision=APPROVED,
                                         risk_score=risk["score"])
            return self._finish(device, APPROVED, identity, risk, status,
                                "Approved, but the gate did not confirm "
                                "enablement. Device kept blocked.",
                                log=False)

        return self._finish(device, APPROVED, identity, risk, status,
                            "Approved: gate enablement acknowledged.",
                            log=False)

    # Helpers ---------------------------------------------------------------
    def _finish(self, device, decision, identity, risk, status, message,
                log=True):
        score = risk["score"] if risk else None
        if log:
            self.audit(
                "TRUST_DECISION",
                device=device,
                previous_state=status.state,
                requested_state=status.state,
                trust_decision=decision,
                risk_score=score,
                gate_status=status,
            )
        self.out(f"Decision: {decision} - {message}")
        self.out(describe_status(status))
        return {
            "decision": decision,
            "identity_check": identity,
            "risk": risk,
            "gate": status.to_dict(),
            "connected": status.state == ENABLED,
            "message": message,
        }

    def _log_gate(self, event, previous, requested, status, device,
                  trust_decision, risk_score):
        self.audit(
            event,
            device=device,
            previous_state=previous,
            requested_state=requested,
            trust_decision=trust_decision,
            risk_score=risk_score,
            gate_status=status,
        )

    def _show_device(self, device, identity, risk, status):
        self.out("")
        self.out(f"VID:PID:      {clean_text(device_identifier(device))}")
        self.out(f"Manufacturer: {clean_text(device.get('manufacturer'))}")
        self.out(f"Product:      {clean_text(device.get('product'))}")
        self.out(f"Fingerprint:  {clean_text(device.get('fingerprint'))}")
        self.out(f"Registry:     {identity['status']}")
        self.out(f"Risk:         {risk['score']}/100 ({risk['status']})")
        if identity["status"] == "KNOWN_DEVICE":
            self.out("Matches the registry. This does NOT prove the device is "
                     "safe; descriptors can be copied.")
        elif identity["status"] == "IDENTITY_CHANGED":
            self.out("WARNING: fingerprint differs from the registry.")
        else:
            self.out("Unknown device. It stays blocked unless you approve it.")
        if status.simulated:
            self.out("MOCK MODE: approval only changes a simulated state.")


def describe_status(status):
    if status.hardware_confirmed:
        how = "hardware-confirmed (Pico acknowledged the enable GPIO level)"
    elif status.simulated:
        how = "SIMULATED - no physical isolation"
    else:
        how = "NOT confirmed"
    text = f"Gate: {status.state} [{how}]"
    if status.error:
        text += f" error: {clean_text(status.error)}"
    return text


def load_identity_file(path):
    """
    Read device identities exported by `python -m analyzer.usb_identity --json`
    on the isolated test host. The fingerprint is recomputed here rather than
    trusted from the file.
    """
    with open(path, encoding="utf-8") as file:
        data = json.load(file)
    if isinstance(data, dict):
        data = [data]

    devices = []
    for entry in data:
        if not isinstance(entry, dict) or "error" in entry:
            continue
        identity = {
            "vendor_id": clean_text(entry.get("vendor_id"), 8),
            "product_id": clean_text(entry.get("product_id"), 8),
            "manufacturer": entry.get("manufacturer"),
            "product": entry.get("product"),
        }
        identity["fingerprint"] = compute_fingerprint(identity)
        devices.append(identity)
    return devices


def choose_device(devices, ask=input, out=print):
    if not devices:
        return None
    if len(devices) == 1:
        return devices[0]
    for index, device in enumerate(devices, start=1):
        out(f"{index}. {clean_text(device_identifier(device))} "
            f"{clean_text(device.get('manufacturer'))} "
            f"{clean_text(device.get('product'))}")
    choice = ask("Which device is on the gated port? (number): ").strip()
    if choice.isdigit() and 1 <= int(choice) <= len(devices):
        return devices[int(choice) - 1]
    return None


def main(argv=None):
    parser = argparse.ArgumentParser(description="SYMPACT gated USB approval")
    source = parser.add_mutually_exclusive_group()
    source.add_argument(
        "--identity-file",
        help="JSON exported by `python -m analyzer.usb_identity --json` on "
             "an isolated test host",
    )
    source.add_argument(
        "--scan",
        action="store_true",
        help="Scan devices visible to THIS computer (only on an isolated "
             "test host or for mock-mode development)",
    )
    args = parser.parse_args(argv)

    gate = UsbGate(GateConfig.from_env())

    print("=" * 50)
    print("        SYMPACT GATED USB APPROVAL")
    print("=" * 50)
    if gate.config.mode == MODE_MOCK:
        print("MOCK MODE: no switch hardware is used. Gate states are "
              "SIMULATED and provide NO physical isolation.")

    workflow = GateWorkflow(gate)
    status = workflow.start()
    print(describe_status(status))

    devices = []
    if args.identity_file:
        devices = load_identity_file(args.identity_file)
    elif args.scan:
        print("WARNING: these devices are already connected to this computer;"
              " the gate cannot protect it from them.")
        from analyzer.usb_identity import get_usb_devices
        devices = [d for d in get_usb_devices() if "error" not in d]

    device = choose_device(devices)
    if device is None:
        print("No device identity selected. The gate stays as shown above.")
        gate.close()
        return 1

    result = workflow.evaluate(device)
    gate.close()

    print("\nBefore inserting another device, re-block the gate with:")
    print("  python controller.py block")
    return 0 if result["connected"] else 1


if __name__ == "__main__":
    sys.exit(main())
