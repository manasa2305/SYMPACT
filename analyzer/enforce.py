
# SYMPACT - Enforcement command line (run as Administrator / root)
#
#   python -m analyzer.enforce status
#   python -m analyzer.enforce bootstrap           # dry run: shows the plan
#   python -m analyzer.enforce bootstrap --apply   # turn blocking on
#   python -m analyzer.enforce recover --apply     # break-glass: blocking off
#   python -m analyzer.enforce spike --apply       # Windows week-1 test
#
# TEST IN A VM WITH A SNAPSHOT FIRST. Keep a second way in (RDP, a PS/2 or
# internal laptop keyboard) until bootstrap has been verified on the machine.

import argparse
import json
import sys
import threading
import time

from analyzer.audit_log import append_event
from analyzer.devices import get_device_source
from analyzer.devices.base import DeviceEvent
from analyzer.enforcement import get_enforcer
from analyzer.enforcement.base import EnforcementError


def cmd_status(enforcer, args):
    print(json.dumps(enforcer.status(), indent=2))
    return 0


def cmd_bootstrap(enforcer, args):
    allowed = enforcer.bootstrap(None)
    for line in enforcer.actions:
        print(line)
    if enforcer.dry_run:
        print("\nDry run only. Re-run with --apply to change the system.")
    else:
        append_event({"action": "ENFORCEMENT_BOOTSTRAP",
                      "enforcer": enforcer.name,
                      "trusted_at_bootstrap": len(allowed)})
        print(f"\nBlocking enabled. {len(allowed)} attached devnodes trusted.")
    return 0


def cmd_recover(enforcer, args):
    enforcer.recover()
    for line in enforcer.actions:
        print(line)
    if not enforcer.dry_run:
        append_event({"action": "ENFORCEMENT_RECOVER",
                      "enforcer": enforcer.name})
        print("\nBlocking removed.")
    return 0


def cmd_spike(enforcer, args):
    """
    The plan's riskiest unknown: does adding an instance ID to the allow
    list and rescanning install the device without a reboot?
    Plug in a NEW device after starting this command.
    """
    if not sys.platform.startswith("win"):
        print("The spike is for Windows.")
        return 2

    source = get_device_source()
    arrived = {}
    stop = threading.Event()

    def on_event(event):
        if event.action == DeviceEvent.ADDED and \
                not event.device.get("installed"):
            arrived["device"] = event.device
            arrived["time"] = time.monotonic()
            stop.set()

    print("Plug in a device that has never been connected to this PC...")
    source.watch(on_event, stop)
    device = arrived["device"]
    print(f"Blocked arrival: {device['instance_id']} "
          f"(problem code {device.get('problem_code')})")

    approve_time = time.monotonic()
    enforcer.allow(device)
    for _ in range(60):
        for current, _ in source.enumerate():
            if current.get("instance_id") == device["instance_id"] and \
                    current.get("installed"):
                elapsed = time.monotonic() - approve_time
                print(f"RESULT: installed {elapsed:.1f}s after approval, "
                      "no reboot needed.")
                append_event({"action": "SPIKE_RESULT", "reboot_needed": False,
                              "seconds": round(elapsed, 2)})
                return 0
        time.sleep(0.5)
    print("RESULT: not installed within 30 s. Try unplug/replug; if that "
          "fails, a reboot is needed (fallback plan in the docs).")
    append_event({"action": "SPIKE_RESULT", "reboot_needed": True})
    return 1


COMMANDS = {
    "status": cmd_status,
    "bootstrap": cmd_bootstrap,
    "recover": cmd_recover,
    "spike": cmd_spike,
}


def main(argv=None):
    parser = argparse.ArgumentParser(description="SYMPACT enforcement")
    parser.add_argument("command", choices=sorted(COMMANDS))
    parser.add_argument("--apply", action="store_true",
                        help="actually change the system (default: dry run)")
    args = parser.parse_args(argv)
    dry_run = not args.apply and args.command != "status"
    enforcer = get_enforcer(dry_run=dry_run)
    try:
        return COMMANDS[args.command](enforcer, args)
    except (EnforcementError, PermissionError) as error:
        print(f"Error: {error}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
