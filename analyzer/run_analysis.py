
# SYMPACT - Live USB Trust Workflow

import json
from datetime import datetime, timezone
from pathlib import Path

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
AUDIT_FILE = REPORT_DIR / "audit_log.jsonl"


def log_event(event):
    """Append one audit event as a JSON line."""
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    event["timestamp"] = datetime.now(timezone.utc).isoformat()

    with AUDIT_FILE.open("a", encoding="utf-8") as file:
        file.write(json.dumps(event) + "\n")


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

            log_event({
                "action": decision,
                "vendor_id": device["vendor_id"],
                "product_id": device["product_id"],
                "fingerprint": device["fingerprint"],
                "previous_identity_status": identity_status,
            })

        elif identity_status == "TRUSTED":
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
            "No physical USB isolation or blocking is implemented.",
        ],
    }

    report_path = REPORT_DIR / "latest_scan.json"
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print(f"\nScan report: {report_path}")
    print(f"Audit log:   {AUDIT_FILE}")
    print("\nSYMPACT scan complete.")


if __name__ == "__main__":
    main()
