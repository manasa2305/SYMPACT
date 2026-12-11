
# SYMPACT - Windows Device Installation Restriction policy model
#
# Pure logic: which registry values to write. The registry itself is behind
# a small backend so the logic is testable on any OS.
#
# HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions
#   AllowDenyLayered        DWORD 1   instance ID > device ID > class
#   DenyDeviceClasses       DWORD 1   + subkey DenyDeviceClasses  "1".."n" = {GUID}
#   DenyDeviceClassesRetroactive DWORD 0  never touch installed devices
#   AllowInstanceIDs        DWORD 1   + subkey AllowInstanceIDs   "1".."n" = ID
#   AllowAdminInstall       DWORD 0   admins must not bypass the gate

from analyzer.devices.windows_ids import is_valid_instance_id

POLICY_KEY = r"SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions"
DENY_CLASSES_KEY = POLICY_KEY + r"\DenyDeviceClasses"
ALLOW_IDS_KEY = POLICY_KEY + r"\AllowInstanceIDs"

# Device setup classes that a BadUSB device lands in.
DENY_CLASSES = {
    "HIDClass": "{745a17a0-74d3-11d0-b6fe-00a0c90f57da}",
    "Keyboard": "{4d36e96b-e325-11ce-bfc1-08002be10318}",
    "Mouse": "{4d36e96f-e325-11ce-bfc1-08002be10318}",
    # Composite parents (usbccgp) and hubs live in the USB class; hubs and
    # controllers present at bootstrap are allowed by instance ID.
    "USB": "{36fc9e60-c465-11cf-8056-444553540000}",
    "USBDevice": "{88bae032-5a81-49f0-bc3d-a4ff138216d6}",
}
OPTIONAL_DENY_CLASSES = {
    "DiskDrive": "{4d36e967-e325-11ce-bfc1-08002be10318}",
    "Net": "{4d36e972-e325-11ce-bfc1-08002be10318}",
    "Ports": "{4d36e978-e325-11ce-bfc1-08002be10318}",
}


class MemoryRegistry:
    """In-memory stand-in for HKLM, used by tests and dry runs."""

    def __init__(self):
        self.keys = {}

    def read_values(self, key):
        return dict(self.keys.get(key, {}))

    def set_value(self, key, name, value):
        self.keys.setdefault(key, {})[name] = value

    def delete_value(self, key, name):
        self.keys.get(key, {}).pop(name, None)

    def delete_key(self, key):
        for existing in list(self.keys):
            if existing == key or existing.startswith(key + "\\"):
                del self.keys[existing]


def _list_values(registry, key):
    values = registry.read_values(key)
    return [values[name] for name in sorted(values, key=_numeric)]


def _numeric(name):
    try:
        return int(name)
    except ValueError:
        return 1 << 30


def _write_list(registry, key, items):
    for name in list(registry.read_values(key)):
        registry.delete_value(key, name)
    for index, item in enumerate(items, start=1):
        registry.set_value(key, str(index), item)


def allowed_ids(registry):
    return _list_values(registry, ALLOW_IDS_KEY)


def add_allowed_ids(registry, instance_ids):
    current = allowed_ids(registry)
    lowered = {item.lower() for item in current}
    added = []
    for instance_id in instance_ids:
        if not is_valid_instance_id(instance_id):
            raise ValueError(f"Refusing malformed instance ID {instance_id!r}")
        if instance_id.lower() not in lowered:
            current.append(instance_id)
            lowered.add(instance_id.lower())
            added.append(instance_id)
    if added:
        _write_list(registry, ALLOW_IDS_KEY, current)
        registry.set_value(POLICY_KEY, "AllowInstanceIDs", 1)
    return added


def remove_allowed_ids(registry, instance_ids):
    drop = {item.lower() for item in instance_ids}
    current = allowed_ids(registry)
    kept = [item for item in current if item.lower() not in drop]
    _write_list(registry, ALLOW_IDS_KEY, kept)
    return len(current) - len(kept)


def enable_blocking(registry, extra_classes=()):
    classes = list(DENY_CLASSES.values())
    classes += [OPTIONAL_DENY_CLASSES[name] for name in extra_classes]
    registry.set_value(POLICY_KEY, "AllowDenyLayered", 1)
    registry.set_value(POLICY_KEY, "AllowAdminInstall", 0)
    registry.set_value(POLICY_KEY, "DenyDeviceClassesRetroactive", 0)
    _write_list(registry, DENY_CLASSES_KEY, classes)
    registry.set_value(POLICY_KEY, "DenyDeviceClasses", 1)


def blocking_enabled(registry):
    values = registry.read_values(POLICY_KEY)
    return values.get("DenyDeviceClasses") == 1 and \
        values.get("AllowDenyLayered") == 1


def remove_policy(registry):
    """Break-glass / uninstall: delete every value SYMPACT wrote."""
    registry.delete_key(POLICY_KEY)
