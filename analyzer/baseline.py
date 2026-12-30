
# SYMPACT - USB Trust Registry
#
# Every identifier a device reports about itself can be cloned, so an
# approval is bound to a tuple: VID, PID, bcdDevice, serial, the interface
# classes and the physical port. The port is the one fact the host observes
# rather than the device reporting it. Any change to the tuple re-prompts.
#
# Registry format (version 2):
#   {"version": 2, "devices": {"<record id>": {...tuple, approved_at}}}
# Version 1 files ({"VID:PID": "fingerprint"}) are still read, and those
# entries are compared on the fingerprint only until they are re-approved.

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from analyzer.paths import data_dir

BASELINE_FILE = data_dir() / "usb_baseline.json"

REGISTRY_VERSION = 2

HID_CLASS = "03"
# HID combined with these classes is a classic BadUSB pattern
# (keyboard + storage / network / wireless), mirroring USBGuard's reject rule.
RISKY_WITH_HID = {
    "02": "communications (CDC)",
    "08": "mass storage",
    "0a": "CDC data",
    "e0": "wireless controller",
}

TUPLE_FIELDS = (
    "vendor_id",
    "product_id",
    "bcd_device",
    "serial",
    "interface_classes",
    "port_path",
    "fingerprint",
    # Hash of the raw USB descriptors. Only known where sysfs was read.
    "structure_hash",
)


# --------------------------------------------------------------------------
# Storage
# --------------------------------------------------------------------------

def _empty():
    return {"version": REGISTRY_VERSION, "devices": {}}


def migrate(raw):
    """Turn a version-1 {VID:PID: fingerprint} map into the v2 layout."""
    if isinstance(raw, dict) and raw.get("version") == REGISTRY_VERSION:
        raw.setdefault("devices", {})
        return raw

    registry = _empty()
    if not isinstance(raw, dict):
        return registry

    for key, fingerprint in raw.items():
        if not isinstance(fingerprint, str) or ":" not in key:
            continue
        vendor_id, product_id = key.split(":", 1)
        registry["devices"][f"legacy:{key}"] = {
            "vendor_id": vendor_id,
            "product_id": product_id,
            "fingerprint": fingerprint,
            "legacy": True,
        }
    return registry


def load_baseline(path=None):
    path = Path(path or BASELINE_FILE)
    if not path.exists():
        return _empty()

    try:
        return migrate(json.loads(path.read_text(encoding="utf-8")))
    except (json.JSONDecodeError, OSError):
        return _empty()


def save_baseline(baseline, path=None):
    path = Path(path or BASELINE_FILE)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(migrate(baseline), indent=2),
                    encoding="utf-8")


# --------------------------------------------------------------------------
# Identity helpers
# --------------------------------------------------------------------------

def device_key(device):
    return f"{device.get('vendor_id')}:{device.get('product_id')}"


def identity_fingerprint(identity):
    # The fingerprint keeps its original fields so existing registries
    # remain valid; the extra fields are reported alongside it.
    canonical = json.dumps({
        "vendor_id": identity["vendor_id"],
        "product_id": identity["product_id"],
        "manufacturer": identity["manufacturer"],
        "product": identity["product"],
    }, sort_keys=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def record_id(device):
    """
    Registry key for one physical device. With a serial the device can be
    told apart from identical models; without one, the port has to do it.
    """
    serial = device.get("serial")
    anchor = f"sn={serial}" if serial else f"port={device.get('port_path')}"
    return f"{device_key(device)}:{anchor}"


def interface_warnings(device):
    """Explain any risky interface combination, e.g. keyboard + storage."""
    classes = set(device.get("interface_classes") or [])
    if HID_CLASS not in classes:
        return []
    return [
        f"HID combined with {label} (class {cls})"
        for cls, label in sorted(RISKY_WITH_HID.items())
        if cls in classes
    ]


def find_duplicates(devices):
    """
    Record ids that appear more than once among currently attached devices.
    Two devices with the same VID, PID and serial at once is what a clone or
    an inline implant looks like.
    """
    seen = {}
    for device in devices:
        if "error" in device or not device.get("serial"):
            continue
        key = f"{device_key(device)}:sn={device['serial']}"
        seen[key] = seen.get(key, 0) + 1
    return {key for key, count in seen.items() if count > 1}


def _candidates(device, baseline):
    """Registry entries for the same VID:PID."""
    devices = migrate(baseline)["devices"]
    return [(rid, entry) for rid, entry in devices.items()
            if device_key(entry) == device_key(device)]


def field_changed(field, device, entry):
    old, new = entry.get(field) or None, device.get(field) or None
    if entry.get("legacy") and field != "fingerprint":
        return False  # legacy entries only stored the fingerprint
    if field == "structure_hash" and not (old and new):
        return False  # approved or scanned without access to it
    if field == "interface_classes":
        return set(old or []) != set(new or [])
    return old != new


def _differences(device, entry):
    reasons = []

    if entry.get("fingerprint") != device.get("fingerprint"):
        reasons.append("Manufacturer or product string changed.")

    if entry.get("legacy"):
        return reasons  # legacy entries only stored the fingerprint

    if (entry.get("serial") or None) != (device.get("serial") or None):
        reasons.append(
            f"Serial number differs (registered {entry.get('serial')!r}, "
            f"now {device.get('serial')!r}): another unit of a registered "
            "model, or a spoof."
        )

    if entry.get("bcd_device") != device.get("bcd_device"):
        reasons.append(
            f"Device release changed ({entry.get('bcd_device')} -> "
            f"{device.get('bcd_device')})."
        )

    old = set(entry.get("interface_classes") or [])
    new = set(device.get("interface_classes") or [])
    if new - old:
        reasons.append(
            "New interfaces appeared: " + ", ".join(sorted(new - old)) + "."
        )
    if old - new:
        reasons.append(
            "Interfaces disappeared: " + ", ".join(sorted(old - new)) + "."
        )

    if entry.get("port_path") != device.get("port_path"):
        reasons.append(
            f"Device moved from port {entry.get('port_path')} to "
            f"{device.get('port_path')}."
        )

    if field_changed("structure_hash", device, entry):
        reasons.append("USB descriptors changed.")
    return reasons


# --------------------------------------------------------------------------
# Decisions
# --------------------------------------------------------------------------

def check_device(device, baseline):
    candidates = _candidates(device, baseline)

    if not candidates:
        return {
            "status": "NEW_DEVICE",
            "message": "Device is not registered.",
            "reasons": [],
        }

    best_id, best_reasons = None, None
    for rid, entry in candidates:
        reasons = _differences(device, entry)
        if best_reasons is None or len(reasons) < len(best_reasons):
            best_id, best_reasons = rid, reasons

    if best_reasons:
        return {
            "status": "IDENTITY_CHANGED",
            "message": "Device differs from its registered identity.",
            "reasons": best_reasons,
            "matched_record": best_id,
        }

    result = {
        "status": "TRUSTED",
        "message": "Device matches its registered identity.",
        "reasons": [],
        "matched_record": best_id,
    }
    if migrate(baseline)["devices"][best_id].get("legacy"):
        result["message"] += (
            " Legacy entry: re-approve to bind serial, port and interfaces."
        )
    return result


def approve_device(device, baseline, approver="local-user", path=None):
    """Explicitly register a device after user approval."""
    registry = migrate(baseline)
    if registry is not baseline:
        baseline.clear()
        baseline.update(registry)

    entry = {field: device.get(field) for field in TUPLE_FIELDS}
    entry["approved_at"] = datetime.now(timezone.utc).isoformat()
    entry["approver"] = approver

    devices = baseline["devices"]
    # Re-approval replaces the legacy entry for the same VID:PID.
    devices.pop(f"legacy:{device_key(device)}", None)
    devices[record_id(device)] = entry
    save_baseline(baseline, path)


def revoke_device(device, baseline, path=None):
    """Remove every approval for this device (by VID:PID and serial/port)."""
    registry = migrate(baseline)
    if registry is not baseline:
        baseline.clear()
        baseline.update(registry)
    devices = baseline["devices"]
    removed = [rid for rid in list(devices)
               if rid in (record_id(device), f"legacy:{device_key(device)}")]
    for rid in removed:
        del devices[rid]
    if removed:
        save_baseline(baseline, path)
    return removed


def reject_device(device):
    """Return a rejection decision without changing the registry."""
    return {
        "status": "REJECTED",
        "device_key": device_key(device),
        "message": "Device was not added to the trusted registry.",
    }
