# SYMPACT


## Secure Your Machines — Peripheral Authentication, Control & Trust

SYMPACT is a cybersecurity project that proposes a pre-trust USB security gateway for identifying peripherals, analyzing suspicious behavior, and making evidence-based trust decisions before granting access to a protected computer.

## Core Objectives

- Identify USB devices using VID, PID, descriptors, and interface information.
- Detect unexpected HID interfaces and suspicious input behavior.
- Maintain device fingerprints and trust records.
- Generate explainable risk assessments.
- Support controlled approval, restriction, and blocking workflows.
- Build toward hardware-enforced USB isolation and USB-to-OS event correlation.

## Testing

Step-by-step test plan for a Kali VM, plus safe read-only checks on a Windows host:
[docs/testing-guide.md](docs/testing-guide.md).

## Trust Registry

Approvals are bound to an identity tuple: VID, PID, bcdDevice, serial, interface
classes and physical port. The scanner re-prompts when any of them changes, for
example when a keyboard moves port or comes back with an extra mass-storage
interface. It also flags HID combined with storage, CDC or wireless interfaces, and
two attached devices reporting the same VID, PID and serial. Old `VID:PID` registries
are migrated automatically; re-approve those devices to bind the full tuple.

Generated files in `reports/` (registry, scan report, audit log) are local and not
committed.

## Live Monitoring

`python -m analyzer.monitor` evaluates every USB arrival as it happens, including a
device that disconnects and comes back with a new identity (re-enumeration). Add
`--interactive` to approve in the terminal and `--include-present` to also check
devices that are already attached.

- **Windows**: reads the PnP tree directly through CfgMgr32 (no PowerShell), groups
  composite interfaces (`&MI_xx`) under their parent, and uses the location path as
  the port. Device-supplied instance IDs are validated against a strict pattern before
  use. Run from an elevated prompt.
- **Linux**: PyUSB for identity, udev (`pyudev`) for hotplug events.

## Blocking Before the Driver Loads

`python -m analyzer.enforce bootstrap --apply` trusts what is attached now and then
blocks every new USB/HID device before a driver binds. On Windows this uses the
Device Installation Restriction policy. On Linux it uses kernel USB authorization.
`python -m analyzer.monitor --interactive --enforce` then admits devices you approve.
Read [docs/enforcement.md](docs/enforcement.md) first: test in a VM, and know the
break-glass steps.

## Service and Agent

A privileged service (`python -m analyzer.service.main`, or installed as the Windows
service `SympactSvc`) owns enforcement, the registry and the audit log. Users approve
devices through a locked-down named pipe (Windows) or Unix socket (Linux) by typing a
6-digit code that the service generates and checks. See [docs/service.md](docs/service.md).

## Desktop Agent

`python -m analyzer.agent.app` runs a tray icon for the logged-in user and opens an
approval window when the service blocks a device. Focus starts on **Deny**: Enter,
Esc and closing the window all deny. Input is ignored for the first 500 ms, and
the window denies automatically when time runs out. Device names are shown as
plain text, and allowing a device needs the code the service issued. Toasts only
inform and never approve. On Windows, add the agent to the user's startup apps.

## Typing-Speed Detection

Approval cannot catch a device that behaves at first and attacks later. The tray
agent watches each keyboard's timing (Windows Raw Input / Linux evdev) and raises
an alarm on 3 key presses each under 20 ms apart (the USBlock rule) or 15 presses
within 150 ms. It then locks the screen, and the service revokes the device's
approval and disables it. Run it on its own with `python -m analyzer.timing.watch`.

## HID Shield (Linux)

`python -m analyzer.service.main --shield` captures each external keyboard and passes its
keys on only when the rules allow it. New keyboards are held until a code is typed on
them, and a keyboard can be delayed, paused or blocked without affecting the others.
Every decision names its rule, the observed value and the limit. It is off by default
and has not been tested with physical USB devices. Read
[docs/hid-shield.md](docs/hid-shield.md) first.
`python -m analyzer.shield.simulate` compares the defence designs on any computer.

`python -m analyzer.shield.dashboard --demo` opens a local web dashboard with simulated
keyboards, so you can try the shield without any USB device. Without `--demo` it shows
the running service.

## Evaluation

`eval/` holds harmless counter payloads for the Digispark and Pico, plus scripts that
count leaked keystrokes and measure ms from enumeration to block. Use them to compare
no defence, in-process disable and the installation policy. See
[eval/README.md](eval/README.md) for the procedure and scenarios S1–S12 / C1–C2.

## Tamper-Evident Audit Log

Every decision is appended to `reports/audit_log.jsonl`. Each line carries the hash
of the previous line and an HMAC keyed by `reports/.audit_key`, and is mirrored to
syslog/journald where available. Run `python -m analyzer.audit_log verify` to check
the chain: an edited, deleted or reordered line is reported with its line number.

## Cryptographic Device Authentication

Descriptors can be cloned, so SYMPACT-built devices also prove their identity with an
ECDSA P-256 challenge-response over USB endpoint 0, using a key held in a secure
element. A BadUSB board that copies an enrolled device's VID, PID and strings cannot
answer and is blocked. See [docs/crypto-device-auth.md](docs/crypto-device-auth.md).

```bash
pip install -r requirements.txt
python -m analyzer.crypto_auth          # simulated demo, no hardware needed
python -m analyzer.enroll 2e8a:5350     # enroll a real device once
python -m unittest                      # run the tests
```

## Initial Implementation

The first development phase focuses on a Linux-based USB identity analyzer, a preliminary Python risk engine, JSON reports, and Raspberry Pi Pico status control.

## Hardware

- Digispark ATtiny85
- Raspberry Pi Pico

## Project Status

Early prototype — software foundation and hardware integration in progress.

## Limitations

Identifiers are self-reported and can be cloned. Where blocking is active, an
unapproved device inputs nothing. SYMPACT cannot detect a byte-perfect clone in the
same port, an inline implant, an injecting hub, a malicious device the user already
approved (beyond the timing layer), or malware running with admin rights.
Cryptographic authentication covers only devices provisioned with a SYMPACT key.

**Note:** sympact is a developing research prototype. Its initial classifications are not a guarantee that a USB device is safe.
