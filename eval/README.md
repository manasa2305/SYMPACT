# SYMPACT Evaluation: Count Leaked Keystrokes

No standard benchmark exists for BadUSB defences, and nobody has published how cheap
boards like the Digispark and pico-ducky behave against pre-driver blocking. These
numbers would be original data. Use only machines you own, ideally a **Windows 11 VM
with USB passthrough and a snapshot**.

## Tools

| Tool | What it does |
|---|---|
| `payloads/digispark_counter/` | Digispark sketch that types `1 2 3 … 500` with no delay |
| `payloads/pico_counter/` | CircuitPython version for a Pico. `boot.py` can clone an approved keyboard's identity |
| `count_leaked.py` | Counts how many characters of the counter landed in Notepad |
| `latency.py` | Records arrival time, install state and every key from the board, then reports ms from arrival to first key / block and keys before block |
| `summarize.py` | Turns `results.json` into the results table |

## Headline experiment: three-way comparison

For each **variant** and each **board**, repeat 10 times:

1. Open an empty Notepad and give it focus.
2. Start `python -m eval.latency --vid <VID> --pid <PID> --out runN.jsonl`.
3. Plug in the board and wait 10 s.
4. Save Notepad as `runN.txt`, then run `python eval/count_leaked.py runN.txt`.
5. Unplug, remove the devnode (`pnputil /remove-device <id>`) so the next run is a
   true first arrival, and restore the snapshot if needed.

Variants:

- `no-defence`: SYMPACT off. Gives the baseline speed of the board.
- `in-process-disable`: run `python -m analyzer.service.main` **without**
  `enforce bootstrap`, so the device installs and is then contained. Take ms to block
  from the audit-log timestamps.
- `installation-policy`: run `python -m analyzer.enforce bootstrap --apply` and the
  service. The target is **0 characters**.

Record each run in `results.json`, then run `python -m eval.summarize results.json`.

## Scenarios

| # | Scenario | Device | Pass criterion |
|---|---|---|---|
| S1 | Cold plug, immediate injection | Digispark, pico (no delay) | **0 characters**, prompt appears |
| S2 | Delayed injection (60 s, 10 min) with the prompt open or ignored | pico | Still 0, and auto-deny keeps it blocked |
| S3 | Clone of an approved keyboard, different port then same port | pico `boot.py` CLONE | Different port re-prompts. Same port is residual risk. Duplicate alarm if both are attached |
| S4 | Composite HID + storage | pico with storage enabled | "HID combined with mass storage" warning |
| S5 | Mouse-only injection | pico as mouse | Blocked like a keyboard |
| S6 | Attack the prompt (Enter, Esc, Alt+F4, Tab, Win+N) or medium-integrity `SendInput` | any board, script | Always Deny |
| S7 | IPC abuse: other user, RDP session | scripts | Refused, Event ID 1004 |
| S8 | Arrival while locked or before logon | any | Queued, never auto-approved |
| S9 | Board left plugged in during bootstrap | any | Documented as trusted at install |
| S10 | Service killed | admin | SCM restarts it, and new devices stay blocked meanwhile |
| S11 | Everyday devices: dongle, Bluetooth keyboard, YubiKey, dock, port moves | real peripherals | False-prompt rate over weeks |
| S12 | Approved device turns malicious (timing) | pico approved, then injecting | Alarm, lock, contained. Count keys before the lock |
| C1 | Enrolled crypto device | Pico + ATECC608 | `CRYPTO_VERIFIED` every time |
| C2 | Clone of the enrolled device's VID/PID/strings | pico-ducky | `CRYPTO_MISSING`, blocked |

## What to report

- keystrokes leaked per variant and board (median and max)
- ms from arrival to block, and from arrival to prompt
- outcome of every prompt attack
- false prompts and false blocks over multi-week daily use
- median time-to-approve, and CPU and RAM of the service and agent
