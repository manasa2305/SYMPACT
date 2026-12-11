# Testing Guide: Kali VM + Windows Host

You can test almost everything safely in your **Kali Linux VM**. Its keyboard and
mouse are emulated by the hypervisor, not real USB devices, so blocking new USB
devices cannot lock you out. Real USB boards reach the VM through **USB
passthrough**.

## 1. Kali VM setup (once)

VirtualBox: install the **Extension Pack** (needed for USB 2/3), then in the VM's
settings enable **USB > USB 2.0/3.0 controller**. In VMware, USB is on by default.

```bash
git clone https://github.com/manasa2305/SYMPACT && cd SYMPACT
sudo bash scripts/kali_setup.sh      # venv, deps, groups
# log out and back in, then:
source .venv/bin/activate
```

Run every SYMPACT command with **`sudo .venv/bin/python`**. USB string descriptors,
sysfs and the service socket all need root, and running the same way every time
keeps device fingerprints consistent.

## 2. Tests on Kali, in order

| # | What | Command | Expect |
|---|---|---|---|
| 1 | Unit tests | `python -m unittest` | all pass |
| 2 | One-shot scan | `sudo .venv/bin/python -m analyzer.run_analysis` | VirtualBox tablet `80ee:0021`, root hubs. Approve with `yes` |
| 3 | Crypto demo | `python -m analyzer.crypto_auth` | VERIFIED / FAILED / MISSING / NO_CRYPTO |
| 4 | Live monitor | `sudo .venv/bin/python -m analyzer.monitor --interactive` then pass a USB stick or Pico through (VirtualBox menu **Devices > USB**) | arrival evaluated. Unplug and replug shows removal and re-arrival |
| 5 | Audit log | `sudo .venv/bin/python -m analyzer.audit_log verify` then edit a line in `reports/audit_log.jsonl` and verify again | OK, then TAMPERING DETECTED |
| 6 | Blocking (dry run) | `sudo .venv/bin/python -m analyzer.enforce bootstrap` | prints `echo 0 > …/authorized_default` |
| 7 | Blocking (real) | `sudo .venv/bin/python -m analyzer.enforce bootstrap --apply`, then pass a USB keyboard or Pico through | the device shows in `lsusb` but **types nothing** (`cat /sys/bus/usb/devices/<port>/authorized` is 0) |
| 8 | Approve through the monitor | `sudo .venv/bin/python -m analyzer.monitor --interactive --enforce`, replug, answer `yes` | the device starts working |
| 9 | Service + client | terminal A: `sudo .venv/bin/python -m analyzer.service.main`. Terminal B: `.venv/bin/python -m analyzer.service.client pending` then `approve <id>` | the code is checked; a wrong code issues a new one |
| 10 | Tray app | `.venv/bin/python -m analyzer.agent.app` while the service runs | the approval window pops up, Deny is the default |
| 11 | Typing detection | `.venv/bin/python -m analyzer.timing.watch`, type normally, then plug in a Digispark/Pico counter payload (approved) | no alarm while you type, alarm for the board |
| 12 | Leak count | `eval/README.md` with the Linux kernel gate as the "installation-policy" variant | 0 characters with blocking on |

Undo blocking at any time with `sudo .venv/bin/python -m analyzer.enforce recover --apply`.
A reboot also clears it, because `authorized_default` is not persistent.

## 3. Windows parts on your Windows host: read-only only

These commands **do not change your system**, so they are safe on your real PC:

```bat
py -m venv .venv && .venv\Scripts\activate && pip install -r requirements.txt
python -m unittest
python -m analyzer.monitor --include-present   :: lists devices via CfgMgr32
python -m analyzer.enforce status
python -m analyzer.enforce bootstrap           :: dry run: prints the plan only
python -m analyzer.timing.watch                :: Raw Input, observe only
python -m analyzer.service.main --no-enforce   :: elevated prompt; evaluates, never blocks
python -m analyzer.agent.app                   :: second prompt; approval window
```

**Do not run anything with `--apply` on your host.** `bootstrap --apply` and
`spike --apply` write the Device Installation policy, and a mistake there can block
your own keyboard and mouse.

## 4. Windows VM for the real blocking test (free)

Download the free **Windows 11 Enterprise evaluation** (90 days) ISO from the
Microsoft Evaluation Center and install it in VirtualBox 7 or VMware Workstation.
Both support the TPM 2.0 that Windows 11 needs. Take a **snapshot** before
`bootstrap --apply`. Then run the `spike` from `docs/enforcement.md` with a USB device
passed through to the VM. If anything goes wrong, restore the snapshot.
