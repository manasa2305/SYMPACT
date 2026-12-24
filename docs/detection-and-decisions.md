# Detection and decisions: what is built, how it works, what comes next

This covers one part of the project: deciding whether a USB device is behaving
like an attacker.

## 1. The idea in one minute

A real keyboard stays silent until a person presses a key. An attack device
types by itself. So we watch a new device while nobody touches it, record what
happens on the computer, give it a score and decide.

```
device plugged in
      |
      v
capture it  ---->  count its key presses   (silent input test)
      |
      v
record programs and connections            (eBPF)
      |
      v
join them in time order                    (linking)
      |
      v
score  ---->  SAFE / SUSPICIOUS / MALICIOUS  ---->  switch it off
```

## 2. Words you need

| Word | Meaning |
|---|---|
| `evdev` | How Linux delivers key presses to programs, one file per device (`/dev/input/event5`) |
| Grab | Taking a device for ourselves, so what it types reaches no other program |
| eBPF | Small programs that run inside the Linux kernel and report what happens |
| `bpftrace` | A tool that lets us write those small programs in a few lines |
| Fork | A process making a copy of itself. The copy is its child |
| Exec | A process starting to run a different program |
| Hard block | Evidence that blocks on its own, whatever the total score |

## 3. The files

| File | Job |
|---|---|
| `analyzer/risk_engine.py` | The points for each kind of evidence |
| `analyzer/decision.py` | Turns points into SAFE, SUSPICIOUS or MALICIOUS |
| `analyzer/behaviour.py` | Links keys to programs and connections |
| `analyzer/tracer.py` | The eBPF recorder |
| `analyzer/silent_test.py` | The command you run. Uses all of the above |
| `analyzer/simulate.py` | Made-up devices, to see the decisions on any computer |
| `tests/test_decision.py`, `tests/test_linking.py` | Automatic checks |

Read them in that order.

## 4. Scoring

| Evidence | Points | Found by |
|---|---|---|
| Keyboard combined with storage or network | 25 | Check at plug-in |
| Identity differs from the approved one | 20 | Check at plug-in |
| Two devices with the same identity | 40 | Check at plug-in |
| Failed key authentication | 60, hard block | Check at plug-in |
| Typed while nobody touched it | 25, hard block | Silent input test |
| Started a shell or network tool | 25 | eBPF |
| Connected to another computer | 15 | eBPF |

| Score | Decision |
|---|---|
| 0 to 24 | SAFE |
| 25 to 59 | SUSPICIOUS |
| 60 or more | MALICIOUS |

A new device that scores SAFE still needs the user's approval. SAFE means
"nothing bad was seen", not "proven harmless".

The points are our own choice, taken from the project document's examples.
Nothing has been measured to justify them yet.

## 5. One attack, step by step

This output is from a test on a real Linux kernel. The programs and the
connection were real. **The keyboard was a stand-in**, not a USB device.

```
Chain: 1 key(s) from 1.50s -> sh started at 1.70s -> bash started at 1.71s
       -> curl started at 1.72s -> connection to 203.0.113.5:4444 at 1.74s
Decision: MALICIOUS (score 65)
```

1. A key arrives at 1.50 s. Nobody was supposed to touch the device:
   **automatic input, 25 points**.
2. `sh` starts 0.2 s later. It is within 2 s of a key, so it is **linked**.
3. `bash` and `curl` are children of a linked process, so they are linked too:
   **shell or network tool, 25 points**.
4. `curl` connects to another computer: **connection, 15 points**.
5. 25 + 25 + 15 = 65, so MALICIOUS. The automatic input would have blocked it
   even without the other two.

The linking rules are all in `behaviour.py`:

- a program started within 2 s after a key is linked;
- children of a linked process are linked;
- a shell that was already open and copies itself right after a key is linked;
- connections to your own computer (`127.0.0.1`) are ignored.

## 6. How to run it

### Update your Kali VM

```bash
cd ~/SYMPACT
rm analyzer/silent_test.py      # the copy you pasted; the repo has the full one
git pull
sudo apt install -y bpftrace
source .venv/bin/activate
python -m unittest
```

### Commands

```bash
sudo .venv/bin/python -m analyzer.silent_test                      # list devices
sudo .venv/bin/python -m analyzer.silent_test /dev/input/event0    # test one
sudo .venv/bin/python -m analyzer.silent_test --wait               # test the next one plugged in
sudo .venv/bin/python -m analyzer.tracer                           # watch eBPF events live
python -m analyzer.silent_test --replay recordings/run1.jsonl      # any computer
```

| Option | What it does |
|---|---|
| `--wait` | Starts the moment a device appears. Use this for the Digispark, which types as soon as it is plugged in |
| `--enforce` | Switches the USB device off at its first key |
| `--sandbox` | Lets the keys through and records what they cause |
| `--record FILE` | Saves the events, so a teammate can replay them |
| `--seconds N` | Fixed length. Without it the length is random, 20 to 40 s |

> **`--sandbox` runs whatever the device types.** Use it only in a VM with a
> snapshot, with a payload you wrote and understand.

### With a real attack board

In VirtualBox, add a USB filter for the board (VM **Settings > USB**), so it
goes straight to Kali and not to Windows. A Digispark appears twice, first as
its bootloader and then as a keyboard, so add a filter for each.

```bash
sudo .venv/bin/python -m analyzer.silent_test --wait --record recordings/digispark1.jsonl
```

Then plug it in.

## 7. What has been tested and what has not

| Tested | How |
|---|---|
| Scoring and linking rules | Automatic tests |
| eBPF recording of programs, IPv4 and IPv6 connections | Real kernel in Docker (6.18, bpftrace 0.23) |
| `--sandbox`, `--record`, `--replay` | Same place, with a stand-in keyboard |
| `--wait`, `--enforce` | Stand-in keyboard and a fake system folder |

**Not yet tested:** any real USB device with this version, eBPF inside your
Kali VM, and a real Digispark or Pico. Treat the first real runs as tests.

## 8. How an attacker gets past it

Know these before someone asks.

- **Waiting.** A device that stays quiet for longer than 40 seconds is missed.
- **The first moment.** With `--wait`, keys sent before the device is captured
  reach the computer. How many has not been measured.
- **Time is not proof.** An unrelated program that starts within 2 s of a key
  is wrongly linked.
- **Some network traffic is not seen:** data sent without `connect()`, and
  `io_uring`.
- **Typing into a program that is already running** and starts nothing new
  leaves no program to link.
- **Mouse movement is not counted**, only keys and buttons.
- **A crash leaves the device working** (see section 10).
- **Linux only.** It is not connected to the Windows side or the tray app.
- **False alarms.** Bumping a real keyboard during the test marks it malicious.

## 9. Taking it further

Do them in this order.

| # | Task | Where | Done when |
|---|---|---|---|
| 1 | Run the real Digispark with `--wait` and save recordings | No code | You know how many keys leak before capture |
| 2 | Test normal keyboards and mice 20 times or more | No code | You have a false alarm rate |
| 3 | Run the test automatically when a new device arrives | `analyzer/service/core.py` | Plugging in starts the test with no command |
| 4 | Reset the device and compare (switch `authorized` off and on) | New module | A device that changes from storage to keyboard is caught |
| 5 | Record endpoints and HID report descriptors | `analyzer/usb_identity.py` | They are part of the fingerprint |
| 6 | Capture USB traffic with `usbmon` | New module | Traffic is saved with each recording |
| 7 | Export the chain as a graph for the dashboard | `analyzer/behaviour.py` | The chain shows as boxes and arrows |
| 8 | Move to the Raspberry Pi gateway | Hardware needed | The unknown device never touches the PC |

Tasks 1 and 2 give you results for the report. Task 3 makes it feel like a
product.

## 10. Questions an examiner may ask

**Why not just detect fast typing?** An attacker can type slowly. At 50 ms
between keys the speed rule raises no alarm, but the silent test still sees
keys that nobody pressed. `python -m analyzer.simulate` shows this.

**Does the chain prove the device caused the connection?** No. It links by time
and by parent and child processes.

**Why `bpftrace` and not C?** It loads real eBPF programs into the same kernel
hooks, in far less code. Rewriting in C with `libbpf` is possible later.

**Why is the test length random?** So a device cannot be built to wait exactly
that long. A long enough wait still defeats it.

**What happens if the test crashes?** Linux releases the grab, so the device
starts working normally. That is "fail open", and the project document asks for
the opposite. Fixing it needs the hardware gateway, or a design where the device
is switched off unless the test passes. Say this openly.
