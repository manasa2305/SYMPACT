
# SYMPACT evaluation - time from enumeration to block / first keystroke
#
#   python -m eval.latency --vid 2e8a --pid 000a --seconds 30 --out run.jsonl
#
# Records, for the device under test: the time it appeared in the PnP tree,
# whether it was installed, and every key it produced (attributed through
# Raw Input on Windows / evdev on Linux). Then prints the summary used in the
# results table. Start it, then plug in the attack board.

import argparse
import json
import threading
import time


def summarise(events):
    arrival = next((e for e in events if e["type"] == "arrival"), None)
    keys = [e for e in events if e["type"] == "key" and e.get("down")]
    blocked = next((e for e in events if e["type"] == "blocked"), None)
    result = {
        "arrived": arrival is not None,
        "installed_at_arrival": bool(arrival and arrival.get("installed")),
        "keystrokes_seen": len(keys),
        "ms_arrival_to_first_key": None,
        "ms_arrival_to_block": None,
        "keystrokes_before_block": len(keys),
    }
    if arrival and keys:
        result["ms_arrival_to_first_key"] = round(
            keys[0]["t"] - arrival["t"], 1)
    if arrival and blocked:
        result["ms_arrival_to_block"] = round(blocked["t"] - arrival["t"], 1)
        result["keystrokes_before_block"] = sum(
            1 for k in keys if k["t"] <= blocked["t"])
    return result


def record(vid, pid, seconds):
    from analyzer.devices import get_device_source
    from analyzer.devices.base import DeviceEvent
    from analyzer.timing.sources import run_default

    vid, pid = vid.lower(), pid.lower()
    events, lock = [], threading.Lock()
    stop = threading.Event()
    now = lambda: time.perf_counter() * 1000.0  # noqa: E731

    def on_device(event):
        d = event.device
        if (d.get("vendor_id"), d.get("product_id")) != (vid, pid):
            return
        with lock:
            if event.action == DeviceEvent.ADDED:
                t = now()
                events.append({"type": "arrival", "t": t,
                               "installed": d.get("installed"),
                               "problem_code": d.get("problem_code")})
                if d.get("installed") is False:
                    # Refused by the installation policy: blocked before
                    # any driver loaded.
                    events.append({"type": "blocked", "t": t})
            else:
                events.append({"type": "removed", "t": now()})

    def on_key(source, info, key, is_down, _t):
        if (info.get("vendor_id"), info.get("product_id")) == (vid, pid):
            with lock:
                events.append({"type": "key", "t": now(), "down": is_down})

    source = get_device_source()
    source.poll_interval_s = 0.02
    threads = [threading.Thread(target=source.watch, args=(on_device, stop),
                                daemon=True),
               threading.Thread(target=run_default, args=(on_key, stop),
                                daemon=True)]
    for thread in threads:
        thread.start()
    print(f"Recording {vid}:{pid} for {seconds} s. Plug in the board now.")
    time.sleep(seconds)
    stop.set()
    return events


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--vid", required=True)
    parser.add_argument("--pid", required=True)
    parser.add_argument("--seconds", type=float, default=30)
    parser.add_argument("--out", default="latency_run.jsonl")
    args = parser.parse_args()
    events = record(args.vid, args.pid, args.seconds)
    with open(args.out, "w", encoding="utf-8") as file:
        for event in events:
            file.write(json.dumps(event) + "\n")
    print(json.dumps(summarise(events), indent=2))


if __name__ == "__main__":
    main()
