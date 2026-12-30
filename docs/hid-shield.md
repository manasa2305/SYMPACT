# HID shield: hold a keyboard's input until it is trusted

The rest of SYMPACT decides whether a USB device may connect. The shield decides
what happens to each key a connected keyboard sends. It implements chapters 11 and
12 of the research report: a rule table and state machine that can allow, delay,
hold or discard the input of **one** keyboard without touching the others.

It is **Linux only**, off by default, and uses no machine learning and no cloud
service. Both are excluded by the report (section 3.3).

```
external keyboard --> captured (EVIOCGRAB) --> rules --> virtual keyboard --> applications
                                                |
                                                +--> held, delayed or discarded
```

## Running it

Read [Recovery](#recovery) first, and use a VM with a snapshot.

```bash
sudo .venv/bin/python -m analyzer.service.main --shield --shield-release-after 300
```

`--shield-release-after 300` lets every keyboard go after five minutes. Leave it out
once you trust the setup.

When an unknown keyboard is plugged in, the tray agent shows a code. In a terminal:

```bash
python -m analyzer.service.client prompts
python -m analyzer.service.client incidents
```

- **Type the code on the new keyboard.** It is captured, so the code reaches no program.
- **Or press F12 on a trusted keyboard**, for scanners and other devices that cannot type
  a code. This is the only way to continue a paused keyboard. If two devices are asking,
  F12 is ignored, because it is unclear which one you mean.

Everything typed before approval is thrown away.

### Dashboard

A web page for this computer that shows connected keyboards, held keys, the approval code,
the reason for each decision, and which rules are on.

```bash
python -m analyzer.shield.dashboard --demo    # simulated keyboards, any computer
python -m analyzer.shield.dashboard           # the running service
```

Open the address it prints. The demo needs no USB device, no service and no root: plug in
made-up keyboards, type on them, and see what would reach your programs. The real rules
judge them, but the timing is not a measurement.

Without `--demo`, run it as a member of `sympact-approvers`, not as root. It only shows
things. A keyboard is still approved by typing the code on it or pressing F12, so the page
cannot approve one even if something on it is compromised.

The dashboard is a separate program. The service itself still has no network port. The
dashboard listens on `127.0.0.1` only, needs a key that changes at every start, and
refuses requests from other web sites. The key is in the address, so do not share it.
Any program that runs as your user can already ask the service the same questions.

### Hide external keyboards from the desktop

Without this, keys sent in the moment between plug-in and capture can reach the desktop.
**Do not install it if your only keyboard is USB.**

```bash
sudo cp scripts/99-sympact-shield.rules /etc/udev/rules.d/
sudo udevadm control --reload && sudo udevadm trigger -s input
```

## Rules

The most severe match wins: BLOCK, then HOLD, then DELAY, then ALLOW.

| Rule | Condition | Action | Parameters |
|---|---|---|---|
| R01 | Keyboard on an unexpected device type, not approved | BLOCK | `classes` |
| R02 | New keyboard while the screen is locked | BLOCK | |
| R03 | Unknown keyboard | HOLD | |
| R04 | Known keyboard whose identity changed | HOLD | `fields` that count |
| R05 | Same identity already connected | HOLD | |
| R06 | Policy puts the keyboard on probation | DELAY | `devices`, `delay_ms`, `clear_after_keys` |
| R07 | `keys` presses, each under `interval_ms` apart | BLOCK | 3 keys, 20 ms |
| R08 | Typing more regular than `variation` over `window` intervals | HOLD | not set |
| R09 | Listed chord from a keyboard younger than `age_ms`, or on probation | HOLD | not set |
| R10 | Listed chord after `idle_ms` without input | HOLD | not set |
| R11 | `count` failed attempts on one port within `window_ms` | BLOCK for `block_ms` | not set |
| R12 | Accumulated fast typing above `limit` | HOLD | not set |

**"Not set" means the rule is inactive** (R09 still covers keyboards on probation). The
report leaves these values blank until pilot measurements exist, so no numbers were made
up. The service lists them as `inactive_rules` in its log and status. R07 uses the
published USBlock threshold that `analyzer/timing/detector.py` already used.

The existing checks at plug-in (`analyzer/evaluate.py`) still run next to the shield, and
the stricter answer wins. For example, a copy of a connected keyboard on another port is
HOLD under R05, but its risk score of 60 blocks it.

## Policy file

`shield_policy.json` in the data folder (`/var/lib/sympact`). Give only what you change:

```json
{
  "version": "pilot-1",
  "rules": {
    "R06": {"devices": ["046d:c31c"], "delay_ms": 50, "clear_after_keys": 200},
    "R09": {"age_ms": 300000}
  },
  "chords": ["META+R", "ALT+F2", "CTRL+ALT+T"],
  "trusted_keyboards": ["builtin"]
}
```

The numbers above only show the format. They are not recommendations. The file is
re-read when it changes. An invalid file, a deleted file, or one that other users can
write to is refused, and the last valid policy stays in force.

## Logs

Each decision is one record in the existing hash-chained audit log: the rule, the observed
value, the limit, the action, key **counts**, and the policy version and hash. Key names
are never written. `capability` is `L1` when the USB device was switched off, and `L3` when
only its keys are held or discarded.

`sudo .venv/bin/python -m analyzer.shield.incidents /var/lib/sympact/audit_log.jsonl`
groups the records per connection and checks the chain.

## Recovery

- The built-in keyboard is never captured. If none is found, the shield does not start.
  `--shield-without-recovery-keyboard` overrides this. Do not use it without another way
  in, such as SSH.
- If the service stops or crashes, Linux releases every keyboard. The next start logs
  `SHIELD_GAP`.
- With the udev rule installed, external keyboards stay hidden from the desktop while the
  service is not running. Delete the rule to get them back.

## What was tested

| Tested | How |
|---|---|
| Rules, states, buffer, policy, log | `tests/test_shield.py` |
| Capture, hold, code, F12, release order, R07 with switch-off, duplicate, bad policy, crash, restart, timed release | The real service on a stock Ubuntu 6.8 kernel in QEMU, with QEMU's emulated USB keyboard |
| Dashboard: access key, other sites refused, view only, demo | `tests/test_shield_dashboard.py`, and Chromium against the same QEMU setup |
| Defences compared on the same input | `python -m analyzer.shield.simulate` (made-up input) |

**Not tested:** any physical USB device, a real desktop session (X11 or Wayland), the
screen lock check, and the time between plug-in and capture on real hardware. That last
one is the report's pilot test PT2 and decides whether hypothesis H1 can hold. The log
field `capture_ms` starts when the shield *notices* the keyboard, so it does not include
the delay before that. Timing from a virtual machine must not be reported as a result.

## Known limits

- **A copy of an approved keyboard that types like a person gets through** when the
  original is unplugged. Pairs of fast keys with pauses pass R07. The simulator shows both.
- Before the service starts, and between plug-in and capture, there is no protection. The
  text console ignores the udev rule.
- Mice, media keys on their own, Bluetooth keyboards and software-made input are not covered.
- If one device node is both keyboard and pointer, its pointer movement is not passed on.
- Caps Lock and Num Lock lights on captured keyboards do not follow the desktop.
- Pausing on a chord first sends the modifier press and its release, so a desktop may open
  its menu.
- A laptop whose built-in keyboard is connected through USB is treated as external.
- An attacker with root can switch all of this off.

## Differences from the report

- R07 also applies while a keyboard is paused (Figure 4 does not show this). Otherwise,
  confirming one chord would release a machine-speed payload queued behind it.
- Input held before a *new* keyboard is approved is always discarded. The report allows
  either. Input held during a pause is released.

## Next, in the report's order

1. Pilot tests PT1 to PT5 on real hardware, then set the missing parameters.
2. A receiving program that records delivered characters per trial (section 16.1).
3. Comparison with USBGuard, UKIP and Keyblock (chapter 15).
