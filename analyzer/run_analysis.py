
# SYMPACT - Live USB Trust Workflow

import json
from datetime import datetime, timezone
from pathlib import Path

from analyzer.usb_identity import iter_usb_devices
from analyzer.risk_engine import calculate_risk
from analyzer.crypto_auth import (
    CRYPTO_FAILED,
    CRYPTO_MISSING,
    CRYPTO_VERIFIED,
    UsbControlTransport,
    authenticate_device,
    load_key_registry,
)
from analyzer.baseline import (
    load_baseline,
    check_device,
    find_duplicates,
    interface_warnings,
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
    key_registry = load_key_registry()
    scanned = list(iter_usb_devices())
    devices = [identity for identity, _ in scanned]
    results = []
    duplicates = find_duplicates(devices)

    print("=" * 40)
    print("       SYMPACT USB TRUST SCANNER")
    print("=" * 40)

    for index, (device, usb_device) in enumerate(scanned, start=1):
        if "error" in device:
            print(f"\nDevice {index}: Scan error: {device['error']}")
            results.append({"error": device["error"]})
            continue

        identity = check_device(device, baseline)
        identity_status = identity["status"]

        crypto = authenticate_device(
            UsbControlTransport(usb_device), device, key_registry
        )
        spoof_suspected = crypto["status"] in (CRYPTO_FAILED, CRYPTO_MISSING)

        warnings = interface_warnings(device)
        is_duplicate = (
            bool(device.get("serial"))
            and f"{device['vendor_id']}:{device['product_id']}:sn={device['serial']}"
            in duplicates
        )

        evidence = {
            "unexpected_hid": bool(warnings),
            "duplicate_identity": is_duplicate,
            "automatic_input": False,
            "identity_changed": identity_status == "IDENTITY_CHANGED",
            "suspicious_process": False,
            "unexpected_network": False,
            "crypto_auth_failed": spoof_suspected,
        }

        risk = calculate_risk(evidence)

        print(f"\nDevice {index}")
        print(f"VID:PID: {device['vendor_id']}:{device['product_id']}")
        print(f"Manufacturer: {device['manufacturer']}")
        print(f"Product: {device['product']}")
        print(f"Port: {device.get('port_path')}")
        print(f"Interfaces: {device.get('interface_classes')}")
        print(f"Serial: {device.get('serial')}")
        print(f"Identity status: {identity_status}")
        for reason in identity.get("reasons", []):
            print(f"  - {reason}")
        for warning in warnings:
            print(f"WARNING: {warning}")
        if is_duplicate:
            print("WARNING: another attached device reports the same "
                  "VID, PID and serial (possible clone or inline implant).")
        print(f"Crypto auth: {crypto['status']} - {crypto['message']}")
        print(f"Initial risk score: {risk['score']}/100")

        decision = identity_status

        if spoof_suspected:
            # Never offer a fingerprint approval to a device that failed
            # the cryptographic check: its descriptors are not to be trusted.
            print("\nBLOCK: device failed cryptographic authentication.")
            decision = "BLOCKED_SPOOF_SUSPECTED"
            log_event({
                "action": decision,
                "vendor_id": device["vendor_id"],
                "product_id": device["product_id"],
                "fingerprint": device["fingerprint"],
                "crypto_status": crypto["status"],
                "device_uid": crypto.get("uid"),
            })

        elif crypto["status"] == CRYPTO_VERIFIED:
            print("Device proved possession of its enrolled key.")
            decision = "TRUSTED_CRYPTO"

        elif identity_status in ("NEW_DEVICE", "IDENTITY_CHANGED"):
            print("\nThis device is not automatically trusted.")
            if identity_status == "IDENTITY_CHANGED":
                print("WARNING: The device differs from its registered identity.")

            choice = input("Approve this device? (yes/no): ").strip().lower()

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
            "crypto_auth": crypto,
            "interface_warnings": warnings,
            "duplicate_identity": is_duplicate,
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
            "Typing-behaviour, process and network indicators are not collected yet.",
            "Identifiers are self-reported; a byte-perfect clone on the same port matches.",
            "Cryptographic authentication only covers devices enrolled with a SYMPACT key; ordinary keyboards hold no key.",
            "A relay or inline implant can forward challenges to a genuine device.",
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
