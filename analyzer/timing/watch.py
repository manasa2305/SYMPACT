
# SYMPACT - Runtime keystroke watcher
#
#   python -m analyzer.timing.watch            # log only
#   python -m analyzer.timing.watch --respond  # lock screen + ask service
#                                              # to contain the device
#
# Runs in the user's session (the tray agent starts it automatically).

import argparse
import subprocess
import sys
import threading

from analyzer.timing.detector import KeystrokeDetector


def lock_screen():
    """Make further injected keys land on the lock screen."""
    if sys.platform.startswith("win"):
        import ctypes
        ctypes.WinDLL("user32").LockWorkStation()
    else:
        subprocess.run(["loginctl", "lock-session"], shell=False,
                       check=False, capture_output=True)


def report_to_service(alarm, info):
    from analyzer.service import client
    return client.request({
        "op": "input_anomaly",
        "alarm": alarm.as_dict(),
        "vendor_id": info.get("vendor_id"),
        "product_id": info.get("product_id"),
        "instance_id": info.get("instance_id"),
    })


class KeystrokeWatcher:
    def __init__(self, on_alarm, detector=None, runner=None):
        self.detector = detector or KeystrokeDetector()
        self.on_alarm = on_alarm
        if runner is None:
            from analyzer.timing.sources import run_default
            runner = run_default
        self.runner = runner
        self.stop_event = threading.Event()

    def on_key(self, source, info, key, is_down, t_ms):
        alarm = self.detector.feed(source, key, is_down, t_ms)
        if alarm:
            self.on_alarm(alarm, info)

    def start(self):
        thread = threading.Thread(target=self.runner,
                                  args=(self.on_key, self.stop_event),
                                  daemon=True)
        thread.start()
        return thread

    def stop(self):
        self.stop_event.set()


def respond(alarm, info):
    print(f"ALARM {alarm.rule}: {alarm.keys} keys in {alarm.window_ms:.0f} ms "
          f"from {alarm.source} ({info.get('vendor_id')}:"
          f"{info.get('product_id')})")
    lock_screen()
    try:
        print("Service:", report_to_service(alarm, info))
    except Exception as error:
        print(f"Service not reachable: {error}")


def main():
    parser = argparse.ArgumentParser(description="SYMPACT keystroke watcher")
    parser.add_argument("--respond", action="store_true",
                        help="lock the screen and ask the service to "
                             "contain the device")
    args = parser.parse_args()

    def log_only(alarm, info):
        print(f"ALARM {alarm.as_dict()} {info}")

    watcher = KeystrokeWatcher(respond if args.respond else log_only)
    print("Watching keystroke timing. Ctrl+C to stop.")
    thread = watcher.start()
    try:
        while thread.is_alive():
            thread.join(0.5)
    except KeyboardInterrupt:
        watcher.stop()


if __name__ == "__main__":
    main()
