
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


def build(stop_event, enforce=True, socket_path=None):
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
    core.log("SERVICE_STARTED", enforcer=getattr(enforcer, "name", None),
             platform=source.name)
    return core, server


def run(stop_event, data_dir=None, enforce=True, socket_path=None):
    key = "win" if sys.platform.startswith("win") else "linux"
    data_dir = data_dir or os.environ.get("SYMPACT_DATA_DIR") \
        or DEFAULT_DATA_DIR[key]
    prepare_data_dir(data_dir)
    os.environ["SYMPACT_DATA_DIR"] = data_dir
    core, _ = build(stop_event, enforce, socket_path)
    stop_event.wait()
    core.log("SERVICE_STOPPED")


def main():
    parser = argparse.ArgumentParser(description="SYMPACT service")
    parser.add_argument("--data-dir")
    parser.add_argument("--no-enforce", action="store_true",
                        help="evaluate and prompt, but do not change policy")
    parser.add_argument("--socket", help="Linux socket path")
    args = parser.parse_args()
    stop = threading.Event()
    try:
        run(stop, args.data_dir, not args.no_enforce, args.socket)
    except KeyboardInterrupt:
        stop.set()


if __name__ == "__main__":
    main()
