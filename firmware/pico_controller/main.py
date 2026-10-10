
# SYMPACT - Pico USB Gate Controller (MicroPython)
#
# Drives the enable signal of an EXTERNAL USB data switch and answers a small
# serial protocol from the host (hardware/usb_gate.py):
#
#   STATUS   -> STATUS:<BLOCKED|ENABLED|UNKNOWN>:<HW|SIM>:<boot_id>
#   BLOCK    -> GATE_BLOCKED:<HW|SIM>:<boot_id>   (GATE_UNKNOWN if readback fails)
#   APPROVE  -> GATE_ENABLED:HW:<boot_id>         (only with gate hardware)
#   other    -> ERROR:UNKNOWN_COMMAND:<HW|SIM>:<boot_id>
#
# Commands must match exactly (uppercase, no extra characters). Anything that
# is not exactly "APPROVE" can never enable the gate.
#
# HW  = GATE_HARDWARE_INSTALLED is True and the enable GPIO is being driven.
# SIM = development mode: the GPIO is never configured or driven, APPROVE is
#       always refused, and BLOCKED is only a simulated state.
#
# SAFETY NOTE: setting this GPIO to "disabled" at boot is NOT enough on its
# own. Before the Pico boots, while it is being reflashed, if it crashes, or if
# its USB cable is unplugged, the GPIO floats. The external switch circuit MUST
# be designed so that the USB data lines are DISCONNECTED by default (for
# example a pull resistor holding the switch's enable input in its "off"
# state). If the circuit can fail open, this firmware cannot make it safe.

from machine import Pin
import os
import sys
import time

# ============================ Configuration ================================
# Set to True ONLY after the external USB data switch is wired to the Pico.
GATE_HARDWARE_INSTALLED = False

# GPIO number connected to the switch's enable / output-enable input.
GATE_ENABLE_PIN = 15

# True  -> driving the pin HIGH connects the USB data lines (active-high).
# False -> driving the pin LOW connects the USB data lines (active-low,
#          common for "OE#" inputs on analog switch / mux chips).
GATE_ENABLE_ACTIVE_HIGH = True

# Longest accepted command line; longer input is discarded.
MAX_COMMAND_LENGTH = 16
# ===========================================================================

BLOCKED = "BLOCKED"
ENABLED = "ENABLED"
UNKNOWN = "UNKNOWN"


def make_boot_id():
    """Random id chosen at every boot, so the host can detect resets."""
    try:
        value = int.from_bytes(os.urandom(4), "big")
    except (AttributeError, NotImplementedError, OSError):
        value = time.ticks_us()
    return "%08x" % (value & 0xFFFFFFFF)


class Gate:
    def __init__(self, installed, pin_number, active_high, pin_class=Pin,
                 led=None):
        self.installed = installed
        self.mode = "HW" if installed else "SIM"
        self.off_level = 0 if active_high else 1
        self.on_level = 1 - self.off_level
        self.led = led
        self.pin = None
        self.state = UNKNOWN

        if installed:
            # value= sets the output latch BEFORE the pin starts driving, so the
            # pin never briefly drives the "enabled" level.
            self.pin = pin_class(pin_number, pin_class.OUT, value=self.off_level)
        # In SIM mode the GPIO is never touched.

        self.block()

    def block(self):
        if self.pin is None:
            self.state = BLOCKED  # simulated only; reported with mode SIM
        else:
            self.pin.value(self.off_level)
            if self.pin.value() == self.off_level:
                self.state = BLOCKED
            else:
                self.state = UNKNOWN
        self._update_led()
        return self.state

    def enable(self):
        """Caller must have checked installed and state == BLOCKED."""
        self.pin.value(self.on_level)
        if self.pin.value() == self.on_level:
            self.state = ENABLED
        else:
            # Readback mismatch: try to go back to the safe level.
            self.block()
            self.state = UNKNOWN
        self._update_led()
        return self.state

    def _update_led(self):
        if self.led is not None:
            self.led.value(1 if self.state == ENABLED else 0)


def format_reply(body, gate, boot_id):
    return "%s:%s:%s" % (body, gate.mode, boot_id)


def handle_command(command, gate, boot_id):
    """Return the reply line for one complete command line."""
    if command == "STATUS":
        return format_reply("STATUS:" + gate.state, gate, boot_id)

    if command == "BLOCK":
        if gate.block() == BLOCKED:
            return format_reply("GATE_BLOCKED", gate, boot_id)
        return format_reply("GATE_UNKNOWN", gate, boot_id)

    if command == "APPROVE":
        if not gate.installed:
            return format_reply("ERROR:APPROVE_REFUSED_NO_HARDWARE", gate, boot_id)
        if gate.state != BLOCKED:
            return format_reply("ERROR:APPROVE_REFUSED_NOT_BLOCKED", gate, boot_id)
        if gate.enable() == ENABLED:
            return format_reply("GATE_ENABLED", gate, boot_id)
        return format_reply("GATE_UNKNOWN", gate, boot_id)

    return format_reply("ERROR:UNKNOWN_COMMAND", gate, boot_id)


def serve(stream, gate, boot_id, write, max_commands=None):
    """
    Read characters one at a time and handle each complete line. Reading one
    character at a time keeps memory use bounded even if the host sends junk.
    """
    buffer = ""
    overflow = False
    handled = 0

    while max_commands is None or handled < max_commands:
        char = stream.read(1)
        if not char:
            if max_commands is not None:
                return  # end of test input
            time.sleep(0.01)
            continue

        if char in "\r\n":
            if overflow:
                write(format_reply("ERROR:LINE_TOO_LONG", gate, boot_id))
                handled += 1
            elif buffer:
                write(handle_command(buffer, gate, boot_id))
                handled += 1
            buffer = ""
            overflow = False
        elif overflow:
            continue
        elif len(buffer) >= MAX_COMMAND_LENGTH:
            overflow = True
            buffer = ""
        else:
            buffer += char


def main():
    boot_id = make_boot_id()
    led = Pin("LED", Pin.OUT, value=0)
    gate = Gate(GATE_HARDWARE_INSTALLED, GATE_ENABLE_PIN,
                GATE_ENABLE_ACTIVE_HIGH, led=led)

    print(format_reply("SYMPACT_GATE_READY:" + gate.state, gate, boot_id))

    try:
        serve(sys.stdin, gate, boot_id, print)
    finally:
        # Ctrl-C from an IDE or an unexpected error: drive the gate off before
        # dropping to the REPL (the pin would otherwise keep its last level).
        gate.block()


if __name__ == "__main__":
    main()
