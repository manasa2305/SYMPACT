# SYMPACT - HID shield dashboard
#
#   python -m analyzer.shield.dashboard            show the running service
#   python -m analyzer.shield.dashboard --demo     simulated keyboards, no
#                                                  service or USB needed

import argparse
import os
import sys

from analyzer.shield.dashboard.server import DashboardServer


def main():
    parser = argparse.ArgumentParser(description="HID shield dashboard")
    parser.add_argument("--demo", action="store_true",
                        help="simulated keyboards; works on any computer")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--socket", help="Linux socket path of the service")
    args = parser.parse_args()

    if args.demo:
        from analyzer.shield.dashboard.demo import DemoSource
        source = DemoSource()
    else:
        from analyzer.shield.dashboard.source import ServiceSource
        source = ServiceSource(args.socket)
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            print("Note: this does not need root. Prefer a user in the "
                  "sympact-approvers group.", file=sys.stderr)
    try:
        server = DashboardServer(source, args.port)
    except OSError as error:
        print(f"Cannot use port {args.port}: {error}. Try --port 0.",
              file=sys.stderr)
        return 1

    # Not opened automatically: other users could read the address, and the
    # key in it, from the browser's command line.
    print(f"Open this address on this computer:\n\n  {server.url}\n\n"
          "It contains the access key, so do not share it. "
          "Press Ctrl+C to stop.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        source.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
