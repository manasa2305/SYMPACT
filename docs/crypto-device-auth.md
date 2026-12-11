# Cryptographic Device Authentication

VID, PID, serial and string descriptors are reported by the device itself, so any
BadUSB board (Digispark, pico-ducky, Rubber Ducky) can copy them. SYMPACT therefore
adds a challenge-response check: a trusted device holds a private key, ideally inside
a secure element, and must sign a fresh random challenge before the host trusts it.

## What it does and does not prove

| Attack | Stopped? |
|---|---|
| BadUSB copies VID/PID/strings/serial of an enrolled device | **Yes**: it cannot answer the challenge (`CRYPTO_MISSING`) |
| Attacker device implements the protocol with its own key | **Yes**: signature fails or UID is unknown (`CRYPTO_FAILED`) |
| Replay of a recorded signature | **Yes**: every challenge is a new 32-byte random nonce |
| Key extraction from a device that stores the key in MCU flash | No: use a secure element (ATECC608) to make this hard |
| Inline relay / implant forwarding challenges to the genuine device | No: residual risk |
| Off-the-shelf keyboards and mice | Not covered: they hold no key, so they fall back to the descriptor checks and user approval |

## Protocol v1

All messages are **vendor control transfers on endpoint 0** (`bmRequestType` `0x40`
OUT / `0xC0` IN, recipient device, `wValue = wIndex = 0`). Endpoint 0 needs no class
driver, so the check can run before the HID interface is allowed to bind.

| bRequest | Name | Dir | Data |
|---|---|---|---|
| `0xA0` | GET_INFO | IN | 24 bytes: `"SYMP"` · version `0x01` · alg `0x01` · 2 reserved · 16-byte device UID |
| `0xA1` | GET_PUBKEY | IN | 64 bytes: P-256 public key, raw `X‖Y`, big-endian |
| `0xA2` | SET_CHALLENGE | OUT | 32-byte random nonce from the host |
| `0xA3` | GET_SIGNATURE | IN | 64 bytes: ECDSA `r‖s`, big-endian. Return 0 bytes (or NAK) while signing |

The device signs, with ECDSA P-256 / SHA-256:

```
"SYMPACT-AUTH-v1" ‖ nonce(32) ‖ uid(16) ‖ idVendor(2, LE) ‖ idProduct(2, LE) ‖ bcdDevice(2, LE)
```

Binding the descriptor values into the signature stops a genuine answer from being
reused under a different claimed identity. The device must discard the nonce after
one signature. The UID is the secure element's serial number (ATECC608: 9 bytes,
zero-padded to 16) or the RP2040 flash unique ID.

## Host flow (`analyzer/crypto_auth.py`)

1. **Enroll once** in a controlled setting: `python -m analyzer.enroll 2e8a:5350`.
   The host reads UID and public key, checks a proof-of-possession signature and
   stores them in `reports/device_keys.json`.
2. **On every scan**, `authenticate_device()` returns one of:
   - `CRYPTO_VERIFIED`: valid signature from the enrolled key
   - `CRYPTO_FAILED`: protocol spoken but signature/UID/VID:PID wrong
   - `CRYPTO_MISSING`: VID:PID belongs to an enrolled device but the device does not speak the protocol (likely spoof)
   - `NOT_ENROLLED`: capable device, not enrolled yet
   - `NO_CRYPTO_SUPPORT`: ordinary device
3. `CRYPTO_FAILED` and `CRYPTO_MISSING` add the `crypto_auth_failed` evidence
   (weight 60, so **HIGH_RISK** on its own), and the scanner blocks without offering
   a fingerprint approval.

Try it without hardware: `python -m analyzer.crypto_auth` runs a simulated genuine
device, a clone and a descriptor-only spoof.

## Running the check before the HID driver binds (Linux)

To be useful against keystroke injection, the challenge must finish before the
keyboard interface gets a driver. Planned approach, to be verified on hardware:

1. Set `interface_authorized_default` to `0` on each root hub
   (`/sys/bus/usb/devices/usbN/interface_authorized_default`). New devices get
   configured, so endpoint 0 works, but no interface driver binds.
2. On arrival, run the challenge over endpoint 0.
3. On `CRYPTO_VERIFIED`, write `1` to each interface's `authorized` file.
   Otherwise leave the interfaces unauthorized and alert.

With USBGuard, the same idea maps to a rule that blocks the device, then the
SYMPACT service authorizes it through D-Bus after verification. On Windows, a
blocked devnode has no driver and cannot be reached from user mode, so the device
needs a separate WinUSB vendor interface (MS OS 2.0 descriptors), allow-listed by
the installation policy. That belongs to the Windows enforcement phase.

## Firmware design (trusted device)

Recommended reference device: **Raspberry Pi Pico (RP2040) + ATECC608 breakout over I2C**,
built with the Pico SDK and TinyUSB:

- `tud_vendor_control_xfer_cb()` handles `0xA0`–`0xA3` on endpoint 0.
- The private key is generated **inside** the ATECC608 (`GenKey`) and the config/data
  zones are locked, so the key never leaves the chip.
- On SET_CHALLENGE the MCU builds the message above, hashes it with SHA-256 and asks
  the ATECC608 to `Sign` the digest (about 50–100 ms). GET_SIGNATURE returns 0 bytes
  until the signature is ready; the host retries.
- The HID keyboard interface stays the same as any normal keyboard.

Fallback without a secure element: keep the key in Pico flash (or RP2350 OTP on a
Pico 2) and sign with micro-ecc / mbedTLS. Fine for a demo, but anyone with the board
can read the key out, so state that in the limitations.

The Digispark ATtiny85 is best kept as an **attacker** board for the evaluation: with
8 KB flash and 512 B RAM it cannot do ECDSA itself.

## Evaluation scenarios to add

| # | Scenario | Pass criterion |
|---|---|---|
| C1 | Enrolled Pico device | `CRYPTO_VERIFIED` every time; measure challenge latency |
| C2 | pico-ducky / Digispark cloning the enrolled VID:PID and strings | `CRYPTO_MISSING`, blocked, 0 keystrokes once pre-driver gating is in place |
| C3 | Second Pico running the protocol with its own key | `CRYPTO_FAILED` |
| C4 | Replay a captured signature (usbmon/Wireshark) | `CRYPTO_FAILED` |
