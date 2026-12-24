
# SYMPACT - Live USB Trust Workflow (one-shot scan)

import json
from datetime import datetime, timezone
from pathlib import Path

from analyzer.audit_log import append_event
from analyzer.baseline import (
    approve_device,
    find_duplicates,
    load_baseline,
    reject_device,
)
from analyzer.crypto_auth import load_key_registry
from analyzer.devices import get_device_source
from analyzer.evaluate import (
    VERDICT_BLOCK_RISK,
    VERDICT_BLOCK_SPOOF,
    VERDICT_NEEDS_APPROVAL,
    VERDICT_TRUSTED_CRYPTO,
    describe_assessment,
    evaluate_device,
)

from analyzer.paths import data_dir

REPORT_DIR = data_dir()
AUDIT_FILE = REPORT_DIR / "audit_log.jsonl"


def log_event(event):
    """Append one audit event to the hash-chained log."""
    append_event(event, path=AUDIT_FILE)


def audit_record(device, action, assessment):
    return {
        "action": action,
        "vendor_id": device.get("vendor_id"),
        "product_id": device.get("product_id"),
        "serial": device.get("serial"),
        "port_path": device.get("port_path"),
        "fingerprint": device.get("fingerprint"),
        "identity_status": assessment["identity_check"]["status"],
        "crypto_status": assessment["crypto_auth"]["status"],
        "risk_score": assessment["risk"]["score"],
    }


def _enforce(enforcer, action, device):
    if enforcer is None:
        return
    try:
        getattr(enforcer, action)(device)
    except Exception as error:  # enforcement must never crash the prompt
        print(f"Enforcement ({action}) failed: {error}")
        log_event({"action": "ENFORCEMENT_ERROR", "operation": action,
                   "vendor_id": device.get("vendor_id"),
                   "product_id": device.get("product_id"),
                   "error": str(error)})


def decide_interactively(device, assessment, baseline, enforcer=None):
    """Terminal approval used by the one-shot scanner and the monitor."""
    verdict = assessment["verdict"]

    if verdict == VERDICT_BLOCK_SPOOF:
        # Never offer approval to a device that failed the cryptographic
        # check: its descriptors are not to be trusted.
        print("\nBLOCK: device failed cryptographic authentication.")
        if device.get("installed"):
            _enforce(enforcer, "contain", device)
        log_event(audit_record(device, verdict, assessment))
        return verdict

    if verdict == VERDICT_BLOCK_RISK:
        print("\nBLOCK: risk score is too high to offer approval.")
        if device.get("installed"):
            _enforce(enforcer, "contain", device)
        log_event(audit_record(device, verdict, assessment))
        return verdict

    if verdict == VERDICT_TRUSTED_CRYPTO:
        print("Device proved possession of its enrolled key.")
        return verdict

    if verdict != VERDICT_NEEDS_APPROVAL:
        print("Device matches the saved registry.")
        print("Note: a matching identity does not prove safety.")
        return verdict

    print("\nThis device is not automatically trusted.")
    choice = input("Approve this device? (yes/no): ").strip().lower()
    if choice == "yes":
        approve_device(device, baseline)
        _enforce(enforcer, "allow", device)
        decision = "APPROVED"
    else:
        reject_device(device)
        decision = "REJECTED"
    log_event(audit_record(device, decision, assessment))
    return decision


def main():
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    baseline = load_baseline()
    key_registry = load_key_registry()
    source = get_device_source()
    scanned = list(source.enumerate())
    devices = [device for device, _ in scanned]
    duplicates = find_duplicates(devices)
    results = []

    print("=" * 40)
    print("       SYMPACT USB TRUST SCANNER")
    print("=" * 40)

    for index, (device, transport) in enumerate(scanned, start=1):
        if "error" in device:
            print(f"\nDevice {index}: Scan error: {device['error']}")
            results.append({"error": device["error"]})
            continue

        assessment = evaluate_device(device, transport, baseline,
                                     key_registry, duplicates)
        print(f"\nDevice {index}")
        for line in describe_assessment(assessment):
            print(line)

        decision = decide_interactively(device, assessment, baseline)
        print(f"Decision: {decision}")
        results.append(dict(assessment, decision=decision))

    report = {
        "project": "SYMPACT",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "platform": source.name,
        "devices_scanned": len(devices),
        "results": results,
        "limitations": [
            "Behavioral threat detection is not implemented.",
            "Typing-behaviour, process and network indicators are not collected yet.",
            "Identifiers are self-reported; a byte-perfect clone on the same port matches.",
            "Cryptographic authentication only covers devices enrolled with a SYMPACT key; ordinary keyboards hold no key.",
            "A relay or inline implant can forward challenges to a genuine device.",
            "This scan reports and records decisions; blocking before the driver loads is done by the enforcement layer.",
        ],
    }

    report_path = REPORT_DIR / "latest_scan.json"
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print(f"\nScan report: {report_path}")
    print(f"Audit log:   {AUDIT_FILE}")
    print("\nSYMPACT scan complete.")


if __name__ == "__main__":
    main()
