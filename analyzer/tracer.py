# SYMPACT - eBPF recorder for process and network events (Linux, root).
#
# Uses bpftrace to attach small programs inside the kernel. Every time a
# process forks, starts a program or opens a network connection, one line is
# printed, and this module turns it into an event:
#
#   F|time|parent pid|child pid|parent name     fork
#   E|time|pid|program name                     program started
#   C|time|pid|address|port                     connect() call
#
#   sudo apt install bpftrace
#   sudo .venv/bin/python -m analyzer.tracer      # watch events live
#
# Not seen: data sent without connect() (some UDP), and connections made
# through io_uring.

import shutil
import subprocess
import threading
import time

SCRIPT = r"""
#ifndef BPFTRACE_HAVE_BTF
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/sched.h>
#endif

tracepoint:sched:sched_process_fork
{
  printf("F|%llu|%d|%d|%s\n", nsecs, curtask->tgid, args->child_pid,
         comm);
}

tracepoint:sched:sched_process_exec
{
  printf("E|%llu|%d|%s\n", nsecs, curtask->tgid, comm);
}

tracepoint:syscalls:sys_enter_connect
{
  $sa = (struct sockaddr_in *)args->uservaddr;
  if ($sa->sin_family == 2) {
    $p = $sa->sin_port;
    printf("C|%llu|%d|%s|%d\n", nsecs, curtask->tgid,
           ntop(2, $sa->sin_addr.s_addr), (($p & 0xff) << 8) | ($p >> 8));
  }
  if ($sa->sin_family == 10) {
    $sa6 = (struct sockaddr_in6 *)args->uservaddr;
    $p6 = $sa6->sin6_port;
    printf("C|%llu|%d|%s|%d\n", nsecs, curtask->tgid,
           ntop(10, $sa6->sin6_addr.in6_u.u6_addr8),
           (($p6 & 0xff) << 8) | ($p6 >> 8));
  }
}

// Last in the script, so every probe above is attached when this fires.
interval:ms:200
{
  if (@ready == 0) { @ready = 1; printf("R|%llu\n", nsecs); }
}

END { clear(@ready); }
"""


def parse_line(line):
    """One line of bpftrace output to an event, or None. "t" is raw ns."""
    parts = line.rstrip("\n").split("|")
    try:
        kind, t = parts[0], int(parts[1])
        if kind == "R":
            return {"kind": "ready", "t": t}
        if kind == "F":
            return {"kind": "fork", "t": t, "parent": int(parts[2]),
                    "child": int(parts[3]), "name": "|".join(parts[4:])}
        if kind == "E":
            return {"kind": "exec", "t": t, "pid": int(parts[2]),
                    "name": "|".join(parts[3:])}
        if kind == "C":
            host = f"[{parts[3]}]" if ":" in parts[3] else parts[3]
            return {"kind": "connect", "t": t, "pid": int(parts[2]),
                    "dest": f"{host}:{int(parts[4])}"}
    except (IndexError, ValueError):
        return None
    return None


def clock_offset(bpf_s, monotonic_s, boottime_s):
    """
    Older bpftrace stamps events with the monotonic clock, newer versions with
    the boot clock. Pick the one that matches and return what to subtract to
    get monotonic time.
    """
    if abs(boottime_s - bpf_s) < abs(monotonic_s - bpf_s):
        return boottime_s - monotonic_s
    return 0.0


class Tracer:
    """
    start() returns once the probes are live. stop() returns every event seen,
    with "t" in seconds on the time.monotonic() clock.
    """

    def __init__(self):
        self.events = []
        self.errors = []
        self.offset = 0.0
        self.ready = threading.Event()
        self.process = None
        self.threads = []

    def start(self, timeout_s=30):
        if not shutil.which("bpftrace"):
            raise RuntimeError("bpftrace is not installed: "
                               "sudo apt install bpftrace")
        self.process = subprocess.Popen(
            ["bpftrace", "-B", "none", "-e", SCRIPT], shell=False,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            errors="replace")
        self.threads = [threading.Thread(target=target, daemon=True)
                        for target in (self._read_events, self._read_errors)]
        for thread in self.threads:
            thread.start()

        deadline = time.monotonic() + timeout_s
        while not self.ready.wait(0.1):
            if self.process.poll() is not None or time.monotonic() > deadline:
                self.stop()
                raise RuntimeError("bpftrace did not start (run as root): "
                                   + " ".join(self.errors[-5:]))

    def _read_events(self):
        for line in self.process.stdout:
            event = parse_line(line)
            if event is None:
                continue
            if event["kind"] == "ready":
                self.offset = clock_offset(
                    event["t"] / 1e9, time.monotonic(),
                    time.clock_gettime(time.CLOCK_BOOTTIME))
                self.ready.set()
            else:
                self.events.append(event)

    def _read_errors(self):
        for line in self.process.stderr:
            self.errors.append(line.strip())

    def stop(self):
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(10)
            except subprocess.TimeoutExpired:
                self.process.kill()
        for thread in self.threads:
            thread.join(5)
        return [dict(e, t=e["t"] / 1e9 - self.offset) for e in self.events]


def main():
    tracer = Tracer()
    tracer.start()
    print("Recording. Press Ctrl+C to stop.")
    shown = 0
    try:
        while tracer.process.poll() is None:
            time.sleep(0.2)
            for event in tracer.events[shown:]:
                print(event)
                shown += 1
    except KeyboardInterrupt:
        pass
    finally:
        tracer.stop()


if __name__ == "__main__":
    main()
