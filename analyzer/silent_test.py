# SYMPACT - Silent input test on a real input device (Linux, root).
#
#   sudo .venv/bin/python -m analyzer.silent_test              list devices
#   sudo .venv/bin/python -m analyzer.silent_test --wait       test the next
#                                                              device plugged in
#   sudo .venv/bin/python -m analyzer.silent_test /dev/input/event5
#   ... --enforce    switch the device off at its first key
#   ... --sandbox    let its keys reach this computer and record what they do
#                    (disposable VM with a snapshot only)
#   ... --record FILE    save the events
#   python -m analyzer.silent_test --replay FILE               any computer
#
# Without --sandbox the device is captured, so what it types runs nothing.

import argparse
import json
import os
import random
import re
import select
import sys
import time

from analyzer.behaviour import LINK_WINDOW_S, replay
from analyzer.decision import MALICIOUS, decide

PORT_RE = re.compile(r"^\d+-\d+(\.\d+)*$")
MIN_WINDOW_S, MAX_WINDOW_S = 20, 40
GRACE_S = 5  # sandbox mode: keep recording after the last counted key


def port_from_sysfs(path):
    """'.../usb1/1-2/1-2.3/1-2.3:1.0/...' -> '1-2.3', or None if not USB."""
    ports = [part for part in path.replace("\\", "/").split("/")
             if PORT_RE.match(part)]
    return ports[-1] if ports else None


def usb_port(event_path):
    node = f"/sys/class/input/{os.path.basename(event_path)}/device"
    return port_from_sysfs(os.path.realpath(node))


def random_window():
    """Not the same every time, so a device cannot plan to wait it out."""
    return random.SystemRandom().uniform(MIN_WINDOW_S, MAX_WINDOW_S)


def judge(events, window_s, arrival_evidence=()):
    """Combine what was seen at plug-in with what the device then did."""
    seen = replay(events, window_s)
    evidence = {name: True for name in arrival_evidence}
    evidence.update({k: v for k, v in seen.evidence().items() if v})
    return decide(evidence), seen


def load_recording(path):
    """
    Read a file written by --record, or one written by eval/latency.py
    (which has keys and an arrival time, but no window or processes).
    """
    with open(path, encoding="utf-8") as file:
        lines = [json.loads(line) for line in file if line.strip()]
    if lines and lines[0].get("kind") == "meta":
        return lines[0], lines[1:]

    arrival = next((e["t"] for e in lines if e.get("type") == "arrival"), None)
    if arrival is None:
        raise ValueError("Not a recording: no 'meta' or 'arrival' line.")
    keys = [{"kind": "key", "t": (e["t"] - arrival) / 1000.0}
            for e in lines if e.get("type") == "key" and e.get("down")]
    return {"window_s": MAX_WINDOW_S, "arrival_evidence": []}, keys


def save_recording(path, meta, events):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as file:
        for line in [dict(meta, kind="meta")] + events:
            file.write(json.dumps(line) + "\n")


def report(result, seen):
    print(f"Keys seen: {len(seen.keys)}")
    print(f"Decision: {result['decision']} (score {result['score']})")
    if result["evidence"]:
        print(f"Evidence: {', '.join(result['evidence'])}")
    if seen.chain():
        print("Chain: " + " -> ".join(seen.chain()))


# ---------------------------------------------------------------- live test

def wait_for_device():
    from evdev import InputDevice, ecodes, list_devices
    before = set(list_devices())
    print("Plug in the device now...")
    while True:
        for path in set(list_devices()) - before:
            try:
                if ecodes.EV_KEY in InputDevice(path).capabilities():
                    return path
            except OSError:
                pass  # it went away, or is not ready yet
        time.sleep(0.02)


class Capture:
    """Every input node belonging to one physical device."""

    def __init__(self, path, grab):
        self.port = usb_port(path)
        self.grab = grab
        self.devices = {}
        self.add(path)

    def add(self, path):
        from evdev import InputDevice
        device = InputDevice(path)
        if self.grab:
            device.grab()
        self.devices[path] = device

    def refresh(self):
        """A device often appears as several nodes, some a moment later."""
        if not self.port:
            return
        from evdev import list_devices
        for path in list_devices():
            if path not in self.devices and usb_port(path) == self.port:
                try:
                    self.add(path)
                except OSError:
                    pass

    def read_keys(self, timeout_s):
        """Return the time stamps (wall clock) of new key presses."""
        from evdev import ecodes
        if not self.devices:
            time.sleep(timeout_s)
            return []
        by_fd = {d.fd: (p, d) for p, d in self.devices.items()}
        stamps = []
        for fd in select.select(list(by_fd), [], [], timeout_s)[0]:
            path, device = by_fd[fd]
            try:
                stamps += [e.timestamp() for e in device.read()
                           if e.type == ecodes.EV_KEY and e.value == 1]
            except OSError:
                del self.devices[path]  # unplugged
        return stamps

    def close(self):
        for device in self.devices.values():
            try:
                if self.grab:
                    device.ungrab()
                device.close()
            except OSError:
                pass


def identify(port):
    """What the existing checks say about the USB device on this port."""
    if not port:
        return None, []
    try:
        from analyzer.baseline import find_duplicates, load_baseline
        from analyzer.crypto_auth import load_key_registry
        from analyzer.devices import get_device_source
        from analyzer.evaluate import evaluate_device

        scanned = get_device_source().enumerate()
        devices = [device for device, _ in scanned]
        for device, transport in scanned:
            if device.get("port_path") == port:
                assessment = evaluate_device(
                    device, transport, load_baseline(), load_key_registry(),
                    find_duplicates(devices))
                return device, assessment["risk"]["evidence"]
    except Exception as error:  # the behaviour result still stands
        print(f"Could not read the device's identity: {error}")
    return None, []


def block(port, identity):
    from analyzer.baseline import load_baseline, revoke_device
    from analyzer.enforcement import get_enforcer
    get_enforcer().contain({"port_path": port})
    if identity:
        revoke_device(identity, load_baseline())


def run_live(args):
    from evdev import InputDevice

    path = wait_for_device() if args.wait else args.device
    tracer = None
    if args.sandbox:
        from analyzer.tracer import Tracer
        print("SANDBOX: this device's keys WILL run on this computer.")
        tracer = Tracer()
        tracer.start()
    elif not args.wait:
        time.sleep(0.5)  # let the Enter that started this be released

    name = InputDevice(path).name
    window_s = args.seconds or random_window()
    capture = Capture(path, grab=not args.sandbox)
    port = capture.port
    if args.enforce and not port:
        print("Not a USB device, so --enforce cannot switch it off.")

    print(f"Testing {name}. Do not touch it for {window_s:.0f} seconds.")
    events, blocked, identity, arrival = [], False, None, None
    start = time.monotonic()
    wall_to_monotonic = time.time() - start
    end = start + window_s + (GRACE_S if args.sandbox else 0)
    try:
        while time.monotonic() < end:
            capture.refresh()
            for stamp in capture.read_keys(0.05):
                events.append(
                    {"kind": "key", "t": stamp - wall_to_monotonic - start})
            if args.enforce and port and not blocked and not args.sandbox \
                    and any(0 <= e["t"] <= window_s for e in events):
                # Read the identity first: it is gone once switched off.
                identity, arrival = identify(port)
                block(port, identity)
                blocked = True
                break
    finally:
        capture.close()
        traced = tracer.stop() if tracer else []

    events += [dict(e, t=e["t"] - start) for e in traced
               if 0 <= e["t"] - start <= window_s + LINK_WINDOW_S + GRACE_S]
    if arrival is None:
        identity, arrival = identify(port)
    result, seen = judge(events, window_s, arrival)
    if args.enforce and port and not blocked \
            and result["decision"] == MALICIOUS:
        block(port, identity)
        blocked = True

    report(result, seen)
    if blocked:
        print(f"Device on port {port} has been switched off.")

    if args.record:
        save_recording(args.record, {
            "window_s": window_s, "arrival_evidence": arrival,
            "device": name, "sandbox": args.sandbox}, events)
        print(f"Saved to {args.record}")

    from analyzer.audit_log import append_event
    append_event({"action": "BLOCKED_SILENT_TEST" if blocked
                  else "SILENT_TEST",
                  "device": name, "port_path": port,
                  "decision": result["decision"], "score": result["score"],
                  "evidence": result["evidence"]})


def main(argv=None):
    parser = argparse.ArgumentParser(description="SYMPACT silent input test")
    parser.add_argument("device", nargs="?", help="/dev/input/eventN")
    parser.add_argument("--wait", action="store_true")
    parser.add_argument("--seconds", type=float,
                        help="fixed length (default: random 20 to 40)")
    parser.add_argument("--enforce", action="store_true")
    parser.add_argument("--sandbox", action="store_true")
    parser.add_argument("--record", metavar="FILE")
    parser.add_argument("--replay", metavar="FILE")
    args = parser.parse_args(argv)

    if args.replay:
        meta, events = load_recording(args.replay)
        report(*judge(events, meta["window_s"], meta["arrival_evidence"]))
        return 0

    if not sys.platform.startswith("linux"):
        print("The live test needs Linux. --replay works here.")
        return 2

    if not args.device and not args.wait:
        from evdev import InputDevice, list_devices
        for path in list_devices():
            print(path, InputDevice(path).name)
        return 0

    try:
        run_live(args)
    except (OSError, RuntimeError) as error:
        print(f"Error: {error}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
