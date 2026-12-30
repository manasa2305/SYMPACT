# SYMPACT - Simulated keyboards for the dashboard
#
# The real rules, buffers and code check run on made-up devices. Nothing here
# touches USB, the service, the trust registry or the audit log. Times come
# from a browser and a script, so this shows behaviour and measures nothing.

import heapq
import itertools
import math
import os
import threading
import time
from datetime import datetime, timezone
from types import SimpleNamespace

from analyzer.baseline import approve_device
from analyzer.shield.buffer import DOWN, REPEAT, UP
from analyzer.shield.controller import Shield
from analyzer.shield.incidents import build_incidents
from analyzer.shield.policy import Policy

# The age for R09 is an example, so that the rule can be tried.
DEMO_POLICY = {"version": "demo", "rules": {"R09": {"age_ms": 300000}}}
PAYLOAD = "SIMULATED ATTACK TEXT"
MAX_TEXT, MAX_RECORDS, MAX_KEYS = 400, 500, 64
BUILTIN = "builtin"


def _device(name, product, port, serial, classes=("03",)):
    return {"vendor_id": "1209", "product_id": name, "bcd_device": "0100",
            "serial": serial, "product": product, "port_path": port,
            "interface_classes": list(classes), "manufacturer": "Simulated"}


KNOWN = _device("0001", "Your approved keyboard", "1-1", "KNOWN")
# kind -> (device, ms between scripted keys or None if the user types)
KINDS = {
    "known": (KNOWN, None),
    "unknown": (_device("0002", "New keyboard", "1-2", "NEW"), None),
    "injector": (_device("0003", "Disguised USB stick", "1-3", "BAD"), 5),
    "storage": (_device("0004", "Keyboard with storage", "1-4", "BOTH",
                        ("03", "08")), 5),
    "copy_fast": (KNOWN, 5),
    "copy_slow": (KNOWN, 130),
}


def _key_name(char):
    return "KEY_SPACE" if char == " " else f"KEY_{char}"


class DemoSource:
    def __init__(self, clock=time.monotonic, run=True):
        self.clock = clock
        self.lock = threading.Lock()
        self.stopping = threading.Event()
        self._reset()
        if run:
            threading.Thread(target=self._loop, daemon=True).start()

    def close(self):
        self.stopping.set()

    def _now(self):
        return self.clock() * 1000

    def _reset(self):
        self.registry = {"version": 2, "devices": {}}
        self._approve(KNOWN)
        self.records, self.text = [], ""
        self.script, self.order = [], itertools.count()
        self.numbers = itertools.count(1)
        self.offset, self.last_ms = None, 0.0
        store = SimpleNamespace(policy=Policy(DEMO_POLICY),
                                reload=lambda: None)
        self.shield = Shield(
            store, self._deliver, self._log, lambda: self.registry,
            approve=self._approve, revoke=self._revoke,
            block=lambda device: True)

    # ------------------------------------------------- shield callbacks

    def _approve(self, device):
        approve_device(device, self.registry, "demo", os.devnull)

    def _revoke(self, device):
        for name, entry in list(self.registry["devices"].items()):
            if entry.get("serial") == device["serial"]:
                del self.registry["devices"][name]

    def _log(self, action, **fields):
        self.records.append(dict(
            fields, action=action,
            timestamp=datetime.now(timezone.utc).isoformat()))
        del self.records[:-MAX_RECORDS]

    def _deliver(self, key, value):
        if value == UP:
            return
        name = key[4:]
        if name == "BACKSPACE":
            self.text = self.text[:-1]
        elif name not in ("LEFTSHIFT", "RIGHTSHIFT"):
            self.text += {"SPACE": " ", "ENTER": "\n", "LEFTMETA": "[Win]"}.get(
                name, name.lower() if len(name) == 1 else f"[{name}]")
        self.text = self.text[-MAX_TEXT:]

    # -------------------------------------------------------------- time

    def _loop(self):
        while not self.stopping.wait(0.01):
            with self.lock:
                self._advance(self._now())

    def _advance(self, now):
        """Play scripted keys at their own exact times."""
        while self.script and self.script[0][0] <= now:
            t, _, instance, key, value = heapq.heappop(self.script)
            self.shield.tick(t)
            self.shield.key(instance, key, value, t)
        self.shield.tick(now)

    def _type(self, instance, keys, gap_ms, now):
        for i, key in enumerate(keys):
            for value, t in ((DOWN, 0), (UP, min(2, gap_ms / 2))):
                heapq.heappush(self.script, (
                    now + i * gap_ms + t, next(self.order), instance, key,
                    value))

    # ----------------------------------------------------------- actions

    def demo(self, request):
        with self.lock:
            now = self._now()
            self._advance(now)
            getattr(self, {"plug": "_plug", "unplug": "_unplug",
                           "keys": "_keys", "chord": "_chord",
                           "confirm": "_confirm",
                           "reset": "_restart"}[request["do"]])(request, now)
            self._advance(now)

    def _plug(self, request, now):
        kind = request["kind"]
        device, gap_ms = KINDS[kind]
        boards = self.shield.engine.keyboards
        others = [b.device for b in boards.values()]
        used = {d["port_path"] for d in others}
        if device["port_path"] in used:  # a copy needs a port of its own
            port = next(p for p in map("1-{}".format, itertools.count(5))
                        if p not in used)
            device = dict(device, port_path=port)
        if len(boards) >= 6:
            raise ValueError("no free port")
        instance = f"{device['port_path']}/demo{next(self.numbers)}"
        self.shield.attach(instance, dict(device), now, locked=False,
                           others=others)
        if gap_ms:
            self._type(instance, map(_key_name, PAYLOAD), gap_ms, now + 800)

    def _unplug(self, request, now):
        self.shield.detach(str(request["instance"]), now, "unplugged")

    def _chord(self, request, now):
        instance = str(request["instance"])
        for t, key, value in ((0, "KEY_LEFTMETA", DOWN), (40, "KEY_R", DOWN),
                              (80, "KEY_R", UP), (120, "KEY_LEFTMETA", UP)):
            heapq.heappush(self.script, (now + t, next(self.order), instance,
                                         key, value))

    def _confirm(self, request, now):
        self.shield.trusted_key(BUILTIN, self.shield.policy.confirm_key, now)

    def _restart(self, request, now):
        self._reset()

    def _keys(self, request, now):
        """
        Keys typed in the browser, with the browser's own times, because
        several may arrive together after a slow request.
        """
        instance, keys = str(request["instance"]), request["keys"]
        if not isinstance(keys, list) or len(keys) > MAX_KEYS:
            raise ValueError("too many keys")
        for key, value, t in keys:
            if not (isinstance(key, str) and key.startswith("KEY_")
                    and len(key) < 24 and key[4:].isalnum()
                    and value in (UP, DOWN, REPEAT)):
                raise ValueError("bad key")
            t = float(t)
            if not math.isfinite(t):
                raise ValueError("bad time")
            if self.offset is None or not abs(t + self.offset - now) < 2000:
                self.offset = now - t
            self.last_ms = max(self.last_ms, t + self.offset)
            self.shield.key(instance, key, value, self.last_ms)

    # -------------------------------------------------------------- view

    def state(self):
        with self.lock:
            now = self._now()
            self._advance(now)
            view = self.shield.snapshot(now)
            return {
                "mode": "demo", "connected": True,
                "prompts": view.pop("prompts"), "shield": view,
                "pending": [], "text": self.text,
                "history": {"ok": True,
                            "incidents": build_incidents(self.records)[-20:]}}

    def audit(self):
        return {"ok": False,
                "error": "The simulation does not write an audit log."}
