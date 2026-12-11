
# SYMPACT - Enroll a key-holding device for cryptographic authentication
#
# Usage:  python -m analyzer.enroll 2e8a:5350
# Run once per device, in a controlled setting, with only that device plugged.

import sys

import usb.core

from analyzer.crypto_auth import (
    ProtocolError,
    UsbControlTransport,
    enroll_device,
    load_key_registry,
)
from analyzer.usb_identity import describe_device


def main(argv):
    if len(argv) != 2 or ":" not in argv[1]:
        print("Usage: python -m analyzer.enroll VID:PID   (hex, e.g. 2e8a:5350)")
        return 2

    vid, pid = (int(part, 16) for part in argv[1].split(":", 1))
    matches = list(usb.core.find(find_all=True, idVendor=vid, idProduct=pid))
    if len(matches) != 1:
        print(f"Expected exactly one matching device, found {len(matches)}.")
        return 1

    device = matches[0]
    identity = describe_device(device)
    registry = load_key_registry()

    try:
        uid = enroll_device(UsbControlTransport(device), identity, registry)
    except ProtocolError as error:
        print(f"Enrollment failed: {error}")
        return 1

    entry = registry[uid]
    print(f"Enrolled device UID {uid}")
    print(f"VID:PID {entry['vid_pid']}  key fingerprint {entry['key_fingerprint']}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
