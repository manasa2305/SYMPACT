# SYMPACT


### Secure Your Machines — Peripheral Authentication, Control & Trust

SYMPACT is a cybersecurity project that proposes a pre-trust USB security gateway for identifying peripherals, analyzing suspicious behavior, and making evidence-based trust decisions before granting access to a protected computer.

## Core Objectives

- Identify USB devices using VID, PID, descriptors, and interface information.
- Detect unexpected HID interfaces and suspicious input behavior.
- Maintain device fingerprints and trust records.
- Generate explainable risk assessments.
- Support controlled approval, restriction, and blocking workflows.
- Build toward hardware-enforced USB isolation and USB-to-OS event correlation.

## Initial Implementation

The first development phase focuses on a Linux-based USB identity analyzer, a preliminary Python risk engine, JSON reports, and Raspberry Pi Pico status control.

## Hardware

- Digispark ATtiny85
- Raspberry Pi Pico

## Project Status

Early prototype. The software gate control layer is implemented; the physical
USB switch hardware is still outstanding (see below).

**Note:** SYMPACT is a developing research prototype. Its classifications are
not a guarantee that a USB device is safe.

## Current Software Status

> **Current status.** Without the external USB data switch, SYMPACT runs in
> **mock mode**, which provides **no isolation at all**: a BadUSB keyboard
> plugged into the computer will still type. Software alone cannot block USB
> keyboard input.

### What is and is not implemented

| Feature | Status |
| --- | --- |
| Gate control API (`hardware/usb_gate.py`) | Implemented |
| Mock mode (clearly labelled SIMULATED) | Implemented |
| Pico firmware gate protocol (`STATUS` / `BLOCK` / `APPROVE`) | Implemented, tested on CPython with a fake GPIO; **not yet run on a real Pico by this change** |
| Timeout / disconnect / invalid reply / Pico reset → `UNKNOWN` + recovery | Implemented |
| Explicit approval workflow + baseline + risk score | Implemented |
| JSON Lines audit log | Implemented |
| Physical USB isolation | **Requires external switch hardware (not present)** |
| Independent measurement of the D+/D- lines | **Not implemented**: needs a sense circuit |
| Behavioural HID detection (automatic typing, processes, network) | **Not implemented**: those risk indicators are always `False` |

## Project layout

```
controller.py                    CLI: gate status / block / recover
hardware/usb_gate.py             Host-side gate controller (mock or Pico)
firmware/pico_controller/main.py MicroPython firmware for the Pico
analyzer/gate_workflow.py        Gated approval state machine
analyzer/audit.py                JSON Lines audit log (reports/audit_log.jsonl)
analyzer/baseline.py             Device registry (reports/usb_baseline.json)
analyzer/risk_engine.py          Evidence-based risk score
analyzer/usb_identity.py         USB descriptor collection (pyusb)
analyzer/run_analysis.py         Inventory scan of devices on THIS computer
analyzer/trust_manager.py        Manual registry editing
tests/                           Unit tests (no hardware needed)
```

## Install

```bash
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

`pyserial` is only needed in hardware mode and `pyusb` only for live USB
scanning. The test suite needs neither.

## Configuration

All settings are environment variables. Nothing is hard-coded.

| Variable | Default | Meaning |
| --- | --- | --- |
| `SYMPACT_GATE_MODE` | `mock` | `mock` or `hardware` |
| `SYMPACT_SERIAL_PORT` | (none) | Pico serial port, e.g. `/dev/ttyACM0`, `COM5`, `/dev/tty.usbmodem1101` |
| `SYMPACT_SERIAL_BAUD` | `115200` | Baud rate (ignored by USB CDC, kept for compatibility) |
| `SYMPACT_SERIAL_TIMEOUT` | `2.0` | Seconds to wait for each Pico reply |
| `SYMPACT_SERIAL_OPEN_DELAY` | `2.0` | Seconds to wait after opening the port |

Firmware settings (GPIO pin, polarity, hardware present) are at the top of
`firmware/pico_controller/main.py`.

## Running

### Tests

```bash
python -m unittest discover -s tests -t . -v
```

### Mock mode (safe development, no hardware)

```bash
# Gate status / manual block (always simulated in mock mode)
python controller.py status
python controller.py block

# Gated approval using an identity exported from an isolated test host
python -m analyzer.gate_workflow --identity-file device.json
```

Every mock-mode screen and audit record says `SIMULATED` /
`"simulated": true, "hardware_confirmed": false`. Mock mode never reports
physical isolation. **Do not plug a Digispark payload into a computer you care
about while in mock mode, or at any time without working switch hardware.**

### Hardware mode (only after the switch is installed and verified)

```bash
export SYMPACT_GATE_MODE=hardware
export SYMPACT_SERIAL_PORT=/dev/ttyACM0     # your Pico's port
python controller.py recover                # re-establish BLOCKED
python -m analyzer.gate_workflow --identity-file device.json
python controller.py block                  # before inserting another device
```

Close Thonny (or any other serial monitor) first. Only one program can hold
the Pico's serial port.

### Inventory scan (existing)

```bash
python -m analyzer.run_analysis
```

This lists devices **already connected to this computer**. It does not control
the gate.

## How the gate state machine works

The host tracks the **last acknowledged** state: `BLOCKED`, `ENABLED` or
`UNKNOWN`, together with how it was confirmed: `SIMULATED` (mock),
`HARDWARE_ACK` (the Pico, with gate hardware configured, acknowledged it) or
`NONE`.

```
            start / recover()  ── BLOCK ──►  BLOCKED (ack)
                                               │
              explicit "approve" + STATUS check│ APPROVE
                                               ▼
                                            ENABLED (ack)
                                               │ BLOCK
                                               ▼
                                            BLOCKED (ack)

   any timeout, disconnect, invalid reply, unexpected reply,
   Pico reset (boot id changed) or firmware in SIM mode
                         │
                         ▼
               UNKNOWN (needs_recovery) ── recover() ──► BLOCK ──► ...
```

Rules:

1. The requested state starts as `BLOCKED`. In hardware mode the state is
   `UNKNOWN` until the Pico acknowledges `BLOCK`.
2. A failed command never counts as "probably blocked". It makes the state
   `UNKNOWN`, closes the port, and blocks approval until `recover()` succeeds.
3. `allow_usb()` sends `APPROVE` only when it receives an explicit `Approval`
   object **and** the gate is in an acknowledged `BLOCKED` state.
4. Every Pico reply carries a random boot id. If it changes, the Pico was reset,
   and the host goes to `UNKNOWN` and requires recovery.
5. If the firmware reports `SIM` (no hardware configured), hardware mode
   treats that as `UNKNOWN`, not as confirmation.

### Approval workflow (`analyzer/gate_workflow.py`)

1. Request `BLOCKED` (recover once if that fails; stop if it still fails).
2. Load the pre-collected identity (fingerprint is recomputed, not trusted).
3. Compare with the baseline: `NEW_DEVICE`, `IDENTITY_CHANGED` or
   `KNOWN_DEVICE`.
4. Score with the risk engine.
5. `HIGH_RISK` or `SUSPICIOUS`: stays blocked, no prompt.
6. Otherwise ask the operator to type `approve`. **Known devices are asked
   too.** A baseline match never auto-approves. Any other answer (including
   `yes`) means rejected, and the device stays blocked.
7. Before enabling, send a read-only `STATUS` to confirm the Pico is still
   `BLOCKED` with the same boot id, then send `APPROVE`.
8. If enablement is not acknowledged, request `BLOCK`/recover again.
9. Every step is written to `reports/audit_log.jsonl`.

### The delayed HID (Digispark) scenario

The test Digispark starts typing about five seconds after it enumerates.
SYMPACT does **not** race that timer. The design relies on the data lines
already being disconnected **before** the device is inserted:

- The gate is requested `BLOCKED` at startup, and the operator re-blocks
  (`python controller.py block`) before inserting each new device.
- While blocked, the protected computer cannot enumerate the device, so the
  payload cannot reach it, however long the operator takes to decide.
- Once approved, the gate connects the device and the payload **will** run if
  it is malicious. Approval is the security decision. Identity descriptors
  cannot prove intent: a Digispark can report any VID/PID and strings.

### Collecting identity before approval

Through a closed gate, the descriptors cannot be read, because reading them
requires USB enumeration. Identity collection is therefore kept separate:

1. On a **separate, isolated USB-host test machine** (a spare computer or
   Raspberry Pi with nothing sensitive on it and no network credentials), plug
   in the device and run:
   ```bash
   python -m analyzer.usb_identity --json > device.json
   ```
   That machine is exposed to any payload. Treat it as disposable.
2. Copy `device.json` to the SYMPACT host and run
   `python -m analyzer.gate_workflow --identity-file device.json`.

`--scan` reads devices visible to the SYMPACT host itself. Use it only on an
isolated test host or for mock-mode development.

**Never test the Digispark payload on your everyday Windows installation.**

## Audit log

`reports/audit_log.jsonl`, one JSON object per line, always containing:

`timestamp` (UTC), `event`, `device_id` (VID:PID), `fingerprint`,
`previous_state`, `requested_state`, `resulting_state`, `trust_decision`,
`risk_score`, `gate_mode`, `gate_ack`, `simulated`, `hardware_confirmed`,
`error`.

Only these fields are written. Text is stripped of control characters. Raw
serial data, keystrokes and credentials are never logged. The file is in
`.gitignore`.

## Pico firmware setup

See [`firmware/pico_controller/README.md`](firmware/pico_controller/README.md).

## Hardware still required for real isolation

1. **A USB 2.0 data-line switch** between the untrusted device's D+/D- and the
   protected computer. For example, an analog USB switch IC on a breakout
   board with an output-enable input driven at 3.3 V logic (check the
   datasheet: high-impedance when disabled, supports USB 2.0 full/low speed).
2. **A hardware-defined disconnected default.** A pull resistor must hold the
   switch's enable input at its *disconnected* level whenever the Pico is
   unpowered, resetting, being reflashed or unplugged. Check with a
   multimeter/continuity tester that D+/D- are open in all of those cases.
   Check what the switch does when its own supply is off.
3. **Common ground** between the Pico and the switch.
4. **Wiring:** protected computer ⇄ switch ⇄ USB receptacle for the untrusted
   device. Keep D+/D- traces short and paired.
5. **Optional but recommended:** a sense/feedback circuit so the Pico can
   measure the actual switch state. Without it, "hardware-confirmed" means only
   that the Pico drove its enable GPIO and read the same level back.
6. **Optional:** VBUS switching. This design isolates data only, so the device
   is still powered while blocked.
7. **A separate isolated USB-host test machine** for pre-approval identity
   collection (see above).

## Known limitations

- Physical isolation does not exist until the hardware above is built and
  verified.
- The gate controls a single downstream port, one device at a time. SYMPACT
  cannot see when a device is unplugged and replaced; re-block before each
  insertion.
- The device on the gated port cannot be proven to be the same device whose
  identity was collected on the test host.
- Behavioural indicators in the risk engine are not measured; only
  `identity_changed` is real evidence today.
- The baseline key is VID:PID, which can collide across physical devices.
- An approved device is fully connected. SYMPACT does not filter or inspect
  traffic after approval.
