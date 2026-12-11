
# SYMPACT - Live hotplug monitor
#
# Evaluates every device arrival (and re-arrival, which catches devices that
# re-enumerate with a new identity), records it in the audit log, and
# optionally asks for approval in the terminal.
#
# Usage: python -m analyzer.monitor [--interactive] [--include-present]

import argparse
import threading

from analyzer.baseline import find_duplicates, load_baseline
from analyzer.crypto_auth import load_key_registry
from analyzer.devices import get_device_source
from analyzer.devices.base import DeviceEvent
from analyzer.evaluate import describe_assessment, evaluate_device
from analyzer.run_analysis import audit_record, decide_interactively, log_event


class Monitor:
    def __init__(self, source, interactive=False, on_assessment=None,
                 enforcer=None):
        self.source = source
        self.enforcer = enforcer
        self.interactive = interactive
        self.on_assessment = on_assessment
        self.attached = {}
        self.lock = threading.Lock()

    def handle(self, event):
        key = self.source._key(event.device)
        with self.lock:
            if event.action == DeviceEvent.REMOVED:
                self.attached.pop(key, None)
                log_event({"action": "DEVICE_REMOVED",
                           "vendor_id": event.device.get("vendor_id"),
                           "product_id": event.device.get("product_id"),
                           "port_path": event.device.get("port_path")})
                print(f"\n[-] Removed {event.device.get('vendor_id')}:"
                      f"{event.device.get('product_id')}")
                return None

            self.attached[key] = event.device
            duplicates = find_duplicates(list(self.attached.values()))
            assessment = evaluate_device(
                event.device, event.transport, load_baseline(),
                load_key_registry(), duplicates)

        print(f"\n[+] Device arrived")
        for line in describe_assessment(assessment):
            print("    " + line)
        log_event(audit_record(event.device, "DEVICE_ARRIVED", assessment))

        if self.interactive:
            decide_interactively(event.device, assessment, load_baseline(),
                                 self.enforcer)
        if self.on_assessment:
            self.on_assessment(assessment, event)
        return assessment

    def run(self, stop_event, include_present=False):
        self.source.watch(self.handle, stop_event, initial=include_present)


def main():
    parser = argparse.ArgumentParser(description="SYMPACT hotplug monitor")
    parser.add_argument("--interactive", action="store_true",
                        help="ask for approval in this terminal")
    parser.add_argument("--include-present", action="store_true",
                        help="also evaluate devices attached at start")
    parser.add_argument("--enforce", action="store_true",
                        help="apply approvals through the enforcement layer "
                             "(run 'python -m analyzer.enforce bootstrap' "
                             "first; needs admin/root)")
    args = parser.parse_args()

    enforcer = None
    if args.enforce:
        from analyzer.enforcement import get_enforcer
        enforcer = get_enforcer()
    source = get_device_source()
    print(f"SYMPACT monitor ({source.name}). Plug in a device; Ctrl+C to stop.")
    stop = threading.Event()
    try:
        Monitor(source, args.interactive, enforcer=enforcer).run(stop, args.include_present)
    except KeyboardInterrupt:
        stop.set()
        print("\nMonitor stopped.")


if __name__ == "__main__":
    main()
