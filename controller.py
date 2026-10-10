
# SYMPACT - Pico gate controller (command line)
#
# Usage:
#   python controller.py status    ask the Pico for the gate state
#   python controller.py block     request BLOCKED (safe direction)
#   python controller.py recover   reconnect and re-establish BLOCKED
#
# There is intentionally no "approve" command here. Enabling the gate only
# happens through the trust workflow:  python -m analyzer.gate_workflow
#
# Serial port and mode come from environment variables (see README.md):
#   SYMPACT_GATE_MODE=hardware SYMPACT_SERIAL_PORT=/dev/ttyACM0

import sys

from analyzer.audit import log_audit_event
from analyzer.gate_workflow import describe_status
from hardware.usb_gate import BLOCKED, MODE_MOCK, GateConfig, UsbGate

COMMANDS = ("status", "block", "recover")


def run(command, gate):
    previous = gate.get_gate_status().state

    if command == "status":
        # Read-only: STATUS never changes the gate.
        status = gate.refresh_status()
        event = "STATUS_CHECK"
    elif command == "block":
        status = gate.block_usb()
        event = "MANUAL_BLOCK"
        if status.state != BLOCKED or status.needs_recovery:
            status = gate.recover()
            event = "MANUAL_BLOCK_RECOVERY"
    elif command == "recover":
        status = gate.recover()
        event = "RECOVERY"
    else:
        raise ValueError(f"unknown command {command!r}")

    log_audit_event(event, previous_state=previous, gate_status=status)
    return status


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv

    if argv:
        command = argv[0].strip().lower()
    else:
        print("1. STATUS")
        print("2. BLOCK")
        print("3. RECOVER")
        choice = input("Choose an action: ").strip()
        command = {"1": "status", "2": "block", "3": "recover"}.get(choice)

    if command not in COMMANDS:
        print("Invalid choice. Use: status, block or recover.")
        return 2

    gate = UsbGate(GateConfig.from_env())
    if gate.config.mode == MODE_MOCK:
        print("MOCK MODE: no switch hardware is used; states are SIMULATED.")

    status = run(command, gate)
    gate.close()

    print(describe_status(status))
    if status.acknowledgement:
        print("Pico acknowledgement:", status.acknowledgement)
    return 0 if not status.needs_recovery else 1


if __name__ == "__main__":
    sys.exit(main())
