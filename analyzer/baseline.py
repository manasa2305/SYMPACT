
# SYMPACT - USB Trust Registry

import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
BASELINE_FILE = BASE_DIR / "reports" / "usb_baseline.json"


def load_baseline():
    if not BASELINE_FILE.exists():
        return {}

    try:
        return json.loads(BASELINE_FILE.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {}


def save_baseline(baseline):
    BASELINE_FILE.parent.mkdir(parents=True, exist_ok=True)
    BASELINE_FILE.write_text(
        json.dumps(baseline, indent=2),
        encoding="utf-8",
    )


def device_key(device):
    return f"{device.get('vendor_id')}:{device.get('product_id')}"


def check_device(device, baseline):
    key = device_key(device)
    fingerprint = device.get("fingerprint")

    if key not in baseline:
        return {
            "status": "NEW_DEVICE",
            "message": "Device is not registered.",
        }

    if baseline[key] != fingerprint:
        return {
            "status": "IDENTITY_CHANGED",
            "message": "Fingerprint differs from the registered baseline.",
        }

    # A match only means "seen and approved before". It does not prove the
    # device is safe, so it is reported as KNOWN_DEVICE, never as trusted.
    return {
        "status": "KNOWN_DEVICE",
        "message": (
            "Fingerprint matches the registered baseline. "
            "This does not prove the device is safe."
        ),
    }


def approve_device(device, baseline):
    """Explicitly register a device after user approval."""
    key = device_key(device)
    baseline[key] = device.get("fingerprint")
    save_baseline(baseline)


def reject_device(device):
    """Return a rejection decision without changing the registry."""
    return {
        "status": "REJECTED",
        "device_key": device_key(device),
        "message": "Device was not added to the trusted registry.",
    }
