
# SYMPACT - Interactive Trust Manager

from analyzer.baseline import (
    load_baseline,
    approve_device,
    reject_device,
    check_device,
)


def evaluate_device(device, baseline):
    result = check_device(device, baseline)

    print("\nDevice:", device.get("vendor_id"), ":", device.get("product_id"))
    print("Fingerprint:", device.get("fingerprint"))
    print("Status:", result["status"])

    if result["status"] == "KNOWN_DEVICE":
        print("This fingerprint matches the current registry.")
        return result

    if result["status"] == "IDENTITY_CHANGED":
        print("WARNING: Identity changed. Investigate before approval.")

    choice = input("Approve and register this fingerprint? (yes/no): ")
    if choice.strip().lower() == "yes":
        approve_device(device, baseline)
        return {"status": "APPROVED"}

    return reject_device(device)


def main():
    baseline = load_baseline()

    print("SYMPACT Trust Manager")
    print("=====================")

    vendor_id = input("Vendor ID (hex, e.g. 1234): ").strip().lower()
    product_id = input("Product ID (hex, e.g. 5678): ").strip().lower()
    fingerprint = input("Fingerprint to register/check: ").strip()

    device = {
        "vendor_id": vendor_id,
        "product_id": product_id,
        "fingerprint": fingerprint,
    }

    result = evaluate_device(device, baseline)
    print("\nDecision:", result["status"])


if __name__ == "__main__":
    main()
