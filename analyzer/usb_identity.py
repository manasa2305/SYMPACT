
# SYMPACT - USB Device Identity Analyzer

import hashlib
import json

import usb.core
import usb.util


def safe_get_string(device, descriptor_index):
    """Read a USB string descriptor safely."""
    if not descriptor_index:
        return None

    try:
        return usb.util.get_string(device, descriptor_index)
    except (ValueError, usb.core.USBError, NotImplementedError):
        return None


def port_path(device):
    """Physical location, e.g. '1-2.3'. Host-side fact a device can't pick."""
    numbers = getattr(device, "port_numbers", None)
    if not numbers:
        return None
    return f"{device.bus}-" + ".".join(str(n) for n in numbers)


def interface_classes(device):
    """Sorted list of interface classes, e.g. ['03'] for a plain keyboard."""
    classes = set()
    try:
        for config in device:
            for interface in config:
                classes.add(f"{interface.bInterfaceClass:02x}")
    except (usb.core.USBError, NotImplementedError, ValueError):
        pass
    return sorted(classes)


def describe_device(device):
    identity = {
        "vendor_id": f"{device.idVendor:04x}",
        "product_id": f"{device.idProduct:04x}",
        "bcd_device": f"{device.bcdDevice:04x}",
        "manufacturer": safe_get_string(device, device.iManufacturer),
        "product": safe_get_string(device, device.iProduct),
        "serial": safe_get_string(device, device.iSerialNumber),
        "interface_classes": interface_classes(device),
        "port_path": port_path(device),
    }

    # The fingerprint keeps its original fields so existing registries
    # remain valid; the extra fields are reported alongside it.
    canonical = json.dumps({
        "vendor_id": identity["vendor_id"],
        "product_id": identity["product_id"],
        "manufacturer": identity["manufacturer"],
        "product": identity["product"],
    }, sort_keys=True)
    identity["fingerprint"] = hashlib.sha256(
        canonical.encode("utf-8")
    ).hexdigest()
    return identity


def iter_usb_devices():
    """Yield (identity, pyusb_device) pairs for visible USB devices."""
    for device in usb.core.find(find_all=True):
        try:
            yield describe_device(device), device
        except (usb.core.USBError, AttributeError) as error:
            yield {"error": str(error)}, None


def get_usb_devices():
    """Collect identity information for visible USB devices."""
    return [identity for identity, _ in iter_usb_devices()]


if __name__ == "__main__":
    detected = get_usb_devices()

    print("SYMPACT USB Identity Scan")
    print("=========================")

    if not detected:
        print("No USB devices detected by PyUSB.")
    else:
        for index, device in enumerate(detected, start=1):
            print(f"\nDevice {index}")
            print(json.dumps(device, indent=2))
