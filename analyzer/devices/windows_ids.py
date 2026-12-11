
# SYMPACT - Parsing Windows device IDs (pure functions, testable anywhere)
#
# Instance IDs embed the device-supplied serial, so they are attacker
# controlled. Every ID is validated against a strict pattern before it is
# used anywhere, and never interpolated into a shell or PowerShell string.

import re

MAX_ID_LEN = 200

INSTANCE_ID_RE = re.compile(
    r"^(USB|HID)\\"
    r"(VID_[0-9A-Fa-f]{4}&PID_[0-9A-Fa-f]{4}"
    r"(&MI_[0-9A-Fa-f]{2})?(&REV_[0-9A-Fa-f]{4})?"
    r"(&Col[0-9A-Fa-f]{2})?|ROOT_HUB[0-9]*|[A-Za-z0-9_&]+)"
    r"\\[A-Za-z0-9&_.{}\-#]{1,128}$",
    re.IGNORECASE,
)
VID_PID_RE = re.compile(r"VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})")
MI_RE = re.compile(r"&MI_([0-9A-Fa-f]{2})")
REV_RE = re.compile(r"&REV_([0-9A-Fa-f]{4})")
CLASS_RE = re.compile(r"Class_([0-9A-Fa-f]{2})")
LOCATION_RE = re.compile(r"Port_#(\d+)\.Hub_#(\d+)")


def is_valid_instance_id(instance_id):
    return (
        isinstance(instance_id, str)
        and 0 < len(instance_id) <= MAX_ID_LEN
        and INSTANCE_ID_RE.match(instance_id) is not None
    )


def parse_instance_id(instance_id):
    """
    'USB\\VID_046D&PID_C31C\\ABC123' ->
    {vendor_id, product_id, interface, instance_suffix, serial}
    """
    if not is_valid_instance_id(instance_id):
        raise ValueError(f"Rejected malformed instance ID: {instance_id!r}")

    enumerator, device_part, suffix = instance_id.split("\\", 2)
    match = VID_PID_RE.search(device_part)
    mi = MI_RE.search(device_part)
    return {
        "enumerator": enumerator.upper(),
        "vendor_id": match.group(1).lower() if match else None,
        "product_id": match.group(2).lower() if match else None,
        "interface": mi.group(1).lower() if mi else None,
        "instance_suffix": suffix,
        # Windows invents a suffix containing '&' (e.g. '5&2a3b4c&0&2') when
        # the device has no serial number; a real serial has no '&'.
        "serial": None if (mi or "&" in suffix) else suffix,
    }


def bcd_from_hardware_ids(hardware_ids):
    for hwid in hardware_ids or []:
        match = REV_RE.search(hwid)
        if match:
            return match.group(1).lower()
    return None


def classes_from_compatible_ids(compatible_ids):
    classes = set()
    for cid in compatible_ids or []:
        match = CLASS_RE.search(cid)
        if match and match.group(1) != "00":
            classes.add(match.group(1).lower())
    return classes


def port_from_location(location_paths, location_information=None):
    """
    Prefer the full location path ('PCIROOT(0)#PCI(1400)#USBROOT(0)#USB(2)#USB(3)'),
    which identifies the physical port across reboots; fall back to
    'Port_#0003.Hub_#0001'.
    """
    for path in location_paths or []:
        if "USBROOT" in path:
            return path
    if location_information:
        match = LOCATION_RE.search(location_information)
        if match:
            return f"hub{int(match.group(2))}-port{int(match.group(1))}"
        return location_information
    return None


def group_composite(records):
    """
    Fold '&MI_xx' interface devnodes into their parent USB device.
    records: list of dicts with instance_id, compatible_ids, ...
    Returns {parent_instance_id: {"parent": record|None, "children": [...]}}
    """
    groups = {}
    by_id = {r["instance_id"]: r for r in records}
    for record in records:
        parsed = record["parsed"]
        if parsed["enumerator"] != "USB" or not parsed["vendor_id"]:
            continue
        if parsed["interface"] is None:
            groups.setdefault(record["instance_id"],
                              {"parent": None, "children": []})
            groups[record["instance_id"]]["parent"] = record
    for record in records:
        parsed = record["parsed"]
        if parsed["enumerator"] != "USB" or parsed["interface"] is None:
            continue
        parent_id = record.get("parent_id")
        if parent_id in groups:
            groups[parent_id]["children"].append(record)
        elif parent_id in by_id:
            groups.setdefault(parent_id, {"parent": by_id[parent_id],
                                          "children": []})
            groups[parent_id]["children"].append(record)
    return groups
