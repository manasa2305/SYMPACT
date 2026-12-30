# SYMPACT - Keyboard identity for the HID shield
#
# Uses the existing trust registry (analyzer/baseline.py); there is no second
# one. A match is evidence, never proof: a faithful copy of an absent trusted
# keyboard is KNOWN_SAME, and only the behaviour and action rules remain.

import hashlib
import json
from collections import namedtuple
from pathlib import Path

from analyzer.baseline import (
    TUPLE_FIELDS,
    check_device,
    device_key,
    field_changed,
    find_duplicates,
    identity_fingerprint,
    migrate,
)

KNOWN_SAME = "KNOWN_SAME"
KNOWN_CHANGED = "KNOWN_CHANGED"
DUPLICATE = "DUPLICATE"
UNKNOWN = "UNKNOWN"

SYSFS_USB = Path("/sys/bus/usb/devices")

INTERFACE_DESCRIPTOR = 4

Verdict = namedtuple("Verdict", "name changed record")


def classify(device, registry, attached=()):
    """`attached` holds the other devices connected right now."""
    check = check_device(device, registry)
    record = check.get("matched_record")
    changed = []
    if check["status"] == "IDENTITY_CHANGED":
        entry = migrate(registry)["devices"][record]
        changed = [f for f in TUPLE_FIELDS if field_changed(f, device, entry)]

    if f"{device_key(device)}:sn={device.get('serial')}" in \
            find_duplicates([device, *attached]):
        return Verdict(DUPLICATE, changed, record)
    name = {"TRUSTED": KNOWN_SAME, "IDENTITY_CHANGED": KNOWN_CHANGED,
            "NEW_DEVICE": UNKNOWN}[check["status"]]
    return Verdict(name, changed, record)


def shield_fingerprint(device):
    """Hash of what the device declares and how it is built, not its port."""
    fields = {f: device.get(f) for f in TUPLE_FIELDS if f != "port_path"}
    return hashlib.sha256(
        json.dumps(fields, sort_keys=True).encode("utf-8")).hexdigest()


def interface_classes(descriptors):
    """
    Interface classes from raw USB descriptors. The device wrote these bytes,
    so parsing stops at the first length that makes no sense.
    """
    classes, offset = set(), 0
    while offset + 2 <= len(descriptors):
        length, kind = descriptors[offset], descriptors[offset + 1]
        if length < 2 or offset + length > len(descriptors):
            break
        if kind == INTERFACE_DESCRIPTOR and length >= 9:
            classes.add(f"{descriptors[offset + 5]:02x}")
        offset += length
    return sorted(classes)


def _text(path):
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip("\n")
    except OSError:
        return None


def read_sysfs_device(port, sysfs=SYSFS_USB):
    """Describe the USB device on `port` the way usb_identity.py does."""
    folder = Path(sysfs) / port
    try:
        raw = (folder / "descriptors").read_bytes()
    except OSError:
        raw = b""
    device = {
        "vendor_id": _text(folder / "idVendor"),
        "product_id": _text(folder / "idProduct"),
        "bcd_device": _text(folder / "bcdDevice"),
        "manufacturer": _text(folder / "manufacturer"),
        "product": _text(folder / "product"),
        "serial": _text(folder / "serial"),
        "interface_classes": interface_classes(raw),
        "port_path": port,
        # Configurations, interfaces, endpoints and polling intervals.
        "structure_hash": hashlib.sha256(raw).hexdigest() if raw else None,
    }
    device["fingerprint"] = identity_fingerprint(device)
    return device
