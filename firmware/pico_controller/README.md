# SYMPACT Pico gate controller firmware

MicroPython firmware for a Raspberry Pi Pico that drives the enable input of an
external USB data switch.

## Configuration (top of `main.py`)

| Setting | Default | Meaning |
| --- | --- | --- |
| `GATE_HARDWARE_INSTALLED` | `False` | Leave `False` until the switch is wired and verified. While `False` the GPIO is never touched, `APPROVE` is refused and every reply says `SIM`. |
| `GATE_ENABLE_PIN` | `15` | GPIO connected to the switch's enable input |
| `GATE_ENABLE_ACTIVE_HIGH` | `True` | `True`: HIGH connects the data lines. `False`: LOW connects them (typical for `OE#` inputs) |
| `MAX_COMMAND_LENGTH` | `16` | Longer lines are discarded with `ERROR:LINE_TOO_LONG` |

## Flashing

1. Install MicroPython on the Pico (hold BOOTSEL, plug in, copy the `.uf2`).
2. Open `main.py` in Thonny, edit the settings above, and save it to the
   Pico as `main.py`.
3. **Close Thonny** so SYMPACT can open the serial port.

## Protocol

Commands are exact, uppercase, one per line (`\n`). Every reply ends with the
mode (`HW` = gate hardware configured, `SIM` = development mode) and a random
boot id that changes every time the Pico restarts.

| Host sends | Pico replies |
| --- | --- |
| (boot) | `SYMPACT_GATE_READY:BLOCKED:<HW\|SIM>:<boot_id>` |
| `STATUS` | `STATUS:<BLOCKED\|ENABLED\|UNKNOWN>:<mode>:<boot_id>` |
| `BLOCK` | `GATE_BLOCKED:<mode>:<boot_id>`, or `GATE_UNKNOWN:...` if the pin readback fails |
| `APPROVE` | `GATE_ENABLED:HW:<boot_id>`; `ERROR:APPROVE_REFUSED_NO_HARDWARE:SIM:...` in SIM mode; `ERROR:APPROVE_REFUSED_NOT_BLOCKED:...` unless currently BLOCKED; `GATE_UNKNOWN:...` on readback failure |
| anything else | `ERROR:UNKNOWN_COMMAND:<mode>:<boot_id>` |

The old `UNTRUSTED` / `TESTING` / `SAFE` commands are no longer accepted.
`SAFE` does **not** enable anything.

## Safety behaviour

- The enable pin is created with its *disabled* level already latched
  (`Pin(..., Pin.OUT, value=off_level)`), so it never briefly drives "enabled".
- After every change the pin is read back. A mismatch reports `GATE_UNKNOWN`
  and drives the pin back to disabled.
- If the program stops (Ctrl-C from an IDE, an exception), a `finally` block
  drives the pin to disabled before dropping to the REPL.
- The onboard LED is on only while the gate is ENABLED.

## A GPIO default is not enough

Before MicroPython starts, while the Pico is in BOOTSEL/reflashing, if it
crashes hard, or if it loses power, the GPIO is **not driven** (it floats or
uses its reset default). The external circuit must therefore keep the USB data
lines **disconnected by default**, for example with a pull resistor on the
switch's enable input to its disabled level. If the circuit can fail open,
this firmware cannot make it safe.

"HW" acknowledgements only mean that the Pico drove its own GPIO and read it
back. They are not an independent measurement of the USB data lines.
