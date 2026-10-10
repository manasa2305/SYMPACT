
# SYMPACT - USB Device Identity Analyzer

import hashlib
import json
import sys

try:
    import usb.core
    import usb.util
except ImportError:  # pyusb is only needed for live scanning
    usb = None

FINGERPRINT_FIELDS = ("vendor_id", "product_id", "manufacturer", "product")


def compute_fingerprint(identity):
    """SHA-256 of the identity fields. Same algorithm used for live scans."""
    fields = {key: identity.get(key) for key in FINGERPRINT_FIELDS}
    canonical = json.dumps(fields, sort_keys=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def safe_get_string(device, descriptor_index):
    """Read a USB string descriptor safely."""
    if not descriptor_index:
        return None

    try:
        return usb.util.get_string(device, descriptor_index)
    except (ValueError, usb.core.USBError, NotImplementedError):
        return None


def get_usb_devices():
    """Collect identity information for visible USB devices."""
    if usb is None:
        raise RuntimeError("pyusb is not installed: pip install pyusb")

    devices = []

    for device in usb.core.find(find_all=True):
        try:
            identity = {
                "vendor_id": f"{device.idVendor:04x}",
                "product_id": f"{device.idProduct:04x}",
                "manufacturer": safe_get_string(
                    device, device.iManufacturer
                ),
                "product": safe_get_string(
                    device, device.iProduct
                ),
            }

            identity["fingerprint"] = compute_fingerprint(identity)

            devices.append(identity)

        except (usb.core.USBError, AttributeError) as error:
            devices.append({"error": str(error)})

    return devices


if __name__ == "__main__":
    detected = get_usb_devices()

    if "--json" in sys.argv:
        # Export for analyzer.gate_workflow --identity-file (see README).
        print(json.dumps(detected, indent=2))
        sys.exit(0)

    print("SYMPACT USB Identity Scan")
    print("=========================")

    if not detected:
        print("No USB devices detected by PyUSB.")
    else:
        for index, device in enumerate(detected, start=1):
            print(f"\nDevice {index}")
            print(json.dumps(device, indent=2))
