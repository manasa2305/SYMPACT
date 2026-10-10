
# SYMPACT - Live USB Trust Workflow

import json
from datetime import datetime, timezone
from pathlib import Path

from analyzer.audit import AUDIT_FILE, log_audit_event
from analyzer.usb_identity import get_usb_devices
from analyzer.risk_engine import calculate_risk
from analyzer.baseline import (
    load_baseline,
    save_baseline,
    check_device,
    approve_device,
    reject_device,
)

BASE_DIR = Path(__file__).resolve().parent.parent
REPORT_DIR = BASE_DIR / "reports"


def main():
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    baseline = load_baseline()
    devices = get_usb_devices()
    results = []

    print("=" * 40)
    print("       SYMPACT USB TRUST SCANNER")
    print("=" * 40)

    for index, device in enumerate(devices, start=1):
        if "error" in device:
            print(f"\nDevice {index}: Scan error: {device['error']}")
            results.append({"error": device["error"]})
            continue

        identity = check_device(device, baseline)
        identity_status = identity["status"]

        evidence = {
            "unexpected_hid": False,
            "automatic_input": False,
            "identity_changed": identity_status == "IDENTITY_CHANGED",
            "suspicious_process": False,
            "unexpected_network": False,
        }

        risk = calculate_risk(evidence)

        print(f"\nDevice {index}")
        print(f"VID:PID: {device['vendor_id']}:{device['product_id']}")
        print(f"Manufacturer: {device['manufacturer']}")
        print(f"Product: {device['product']}")
        print(f"Identity status: {identity_status}")
        print(f"Initial risk score: {risk['score']}/100")

        decision = identity_status

        if identity_status in ("NEW_DEVICE", "IDENTITY_CHANGED"):
            print("\nThis device is not automatically trusted.")
            if identity_status == "IDENTITY_CHANGED":
                print("WARNING: The fingerprint differs from the registry.")

            choice = input("Approve this fingerprint? (yes/no): ").strip().lower()

            if choice == "yes":
                approve_device(device, baseline)
                decision = "APPROVED"
            else:
                reject_device(device)
                decision = "REJECTED"

            # This scanner does not control the USB gate, so gate fields
            # stay empty. See analyzer/gate_workflow.py for gated approval.
            log_audit_event(
                "REGISTRY_DECISION",
                device=device,
                trust_decision=decision,
                risk_score=risk["score"],
            )

        elif identity_status == "KNOWN_DEVICE":
            print("Fingerprint matches the saved registry.")
            print("Note: a matching fingerprint does not prove safety.")

        results.append({
            "device": device,
            "identity_check": identity,
            "risk": risk,
            "decision": decision,
        })

        print(f"Decision: {decision}")

    report = {
        "project": "SYMPACT",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "devices_scanned": len(devices),
        "results": results,
        "limitations": [
            "Behavioral threat detection is not implemented.",
            "Risk indicators are currently simulated as false except identity changes.",
            "The registry key is VID:PID, which may collide across physical devices.",
            "This scanner does not control the USB gate; devices it lists are "
            "already connected to this computer. Use analyzer.gate_workflow "
            "for gated approval.",
        ],
    }

    report_path = REPORT_DIR / "latest_scan.json"
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print(f"\nScan report: {report_path}")
    print(f"Audit log:   {AUDIT_FILE}")
    print("\nSYMPACT scan complete.")


if __name__ == "__main__":
    main()
