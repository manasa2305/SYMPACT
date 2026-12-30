
# SYMPACT - Service entry point (foreground)
#
#   Windows (elevated):  python -m analyzer.service.main
#   Linux (root):        sudo python -m analyzer.service.main
#
# For production on Windows install it as a real service instead:
#   python -m analyzer.service.windows_service install
# which runs this same loop as LocalSystem, auto-start, with restart on
# failure.

import argparse
import os
import signal
import sys
import threading

DEFAULT_DATA_DIR = {
    "win": os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"),
                        "SYMPACT"),
    "linux": "/var/lib/sympact",
}


def prepare_data_dir(path):
    """Create the data folder readable and writable by admins only."""
    os.makedirs(path, exist_ok=True)
    if sys.platform.startswith("win"):
        import subprocess
        # Break inheritance; SYSTEM and Administrators only (by SID so it
        # works on non-English Windows). Argument list, no shell.
        subprocess.run(["icacls", path, "/inheritance:r", "/grant:r",
                        "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"],
                       shell=False, check=False, capture_output=True)
    else:
        os.chmod(path, 0o700)


def start_shield(core, enforcer, stop_event, options):
    """Never fatal: the rest of the service works without the shield."""
    try:
        from analyzer.shield.linux import LinuxShield
        shield = LinuxShield(core, enforcer, **options)
        shield.open()
    except Exception as error:
        core.log("SHIELD_NOT_STARTED", error=str(error))
        print(f"HID shield not started: {error}", file=sys.stderr)
        return
    core.shield = shield
    threading.Thread(target=shield.run, args=(stop_event,),
                     daemon=True).start()


def build(stop_event, enforce=True, socket_path=None, shield=None):
    # Imported late so SYMPACT_DATA_DIR is honoured by every module.
    from analyzer.devices import get_device_source
    from analyzer.service.core import ServiceCore

    enforcer = None
    if enforce:
        from analyzer.enforcement import get_enforcer
        enforcer = get_enforcer()

    core = ServiceCore(enforcer=enforcer)
    source = get_device_source()

    if sys.platform.startswith("win"):
        from analyzer.service.ipc_windows import PipeIpcServer
        server = PipeIpcServer(core)
    else:
        from analyzer.service.ipc_unix import DEFAULT_SOCKET, UnixIpcServer
        server = UnixIpcServer(core, socket_path or DEFAULT_SOCKET)

    def expiry_loop():
        while not stop_event.wait(1.0):
            core.expire()

    threads = [
        server.start(),
        threading.Thread(target=source.watch,
                         args=(core.on_device_event, stop_event),
                         daemon=True),
        threading.Thread(target=expiry_loop, daemon=True),
    ]
    for thread in threads[1:]:
        thread.start()
    if shield is not None:
        start_shield(core, enforcer, stop_event, shield)
    core.log("SERVICE_STARTED", enforcer=getattr(enforcer, "name", None),
             platform=source.name)
    return core, server


def run(stop_event, data_dir=None, enforce=True, socket_path=None,
        shield=None):
    key = "win" if sys.platform.startswith("win") else "linux"
    data_dir = data_dir or os.environ.get("SYMPACT_DATA_DIR") \
        or DEFAULT_DATA_DIR[key]
    prepare_data_dir(data_dir)
    os.environ["SYMPACT_DATA_DIR"] = data_dir
    core, _ = build(stop_event, enforce, socket_path, shield)
    stop_event.wait()
    if core.shield:
        core.shield.stopped.wait(2)
    core.log("SERVICE_STOPPED")


def main():
    parser = argparse.ArgumentParser(description="SYMPACT service")
    parser.add_argument("--data-dir")
    parser.add_argument("--no-enforce", action="store_true",
                        help="evaluate and prompt, but do not change policy")
    parser.add_argument("--socket", help="Linux socket path")
    parser.add_argument("--shield", action="store_true",
                        help="Linux: capture external keyboards and hold "
                             "their input (read docs/hid-shield.md first)")
    parser.add_argument("--shield-release-after", type=float,
                        metavar="SECONDS",
                        help="let every keyboard go after this time")
    parser.add_argument("--shield-without-recovery-keyboard",
                        action="store_true",
                        help="start even if no built-in keyboard is found")
    args = parser.parse_args()
    shield = None
    if args.shield:
        shield = {"release_after_s": args.shield_release_after,
                  "need_recovery": not args.shield_without_recovery_keyboard}

    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    run(stop, args.data_dir, not args.no_enforce, args.socket, shield)


if __name__ == "__main__":
    main()
