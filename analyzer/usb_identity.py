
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


def get_usb_devices():
    """Collect identity information for visible USB devices."""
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

            canonical = json.dumps(identity, sort_keys=True)
            identity["fingerprint"] = hashlib.sha256(
                canonical.encode("utf-8")
            ).hexdigest()

            devices.append(identity)

        except (usb.core.USBError, AttributeError) as error:
            devices.append({"error": str(error)})

    return devices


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
