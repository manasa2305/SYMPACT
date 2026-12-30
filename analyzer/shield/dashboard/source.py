# SYMPACT - Dashboard data from the running service
#
# Asks the service over its authenticated IPC channel, like the other clients.
# It sends no op that changes anything.

import threading
import time

from analyzer.service import client

STATE_TTL_S = 0.5       # several open tabs share one answer
HISTORY_TTL_S = 10.0    # the service re-reads its log for this one


class ServiceSource:
    demo = None

    def __init__(self, socket_path=None, send=client.request,
                 clock=time.monotonic):
        self.kwargs = {"path": socket_path} if socket_path else {}
        self.send = send
        self.clock = clock
        self.lock = threading.Lock()
        self._state = self._state_at = None
        self._history = self._history_at = self._history_for = None

    def close(self):
        pass

    def _ask(self, op):
        return self.send({"op": op}, **self.kwargs)

    def state(self):
        with self.lock:
            now = self.clock()
            if self._state is None or now - self._state_at >= STATE_TTL_S:
                self._state = self._read(now)
                self._state_at = now
            return self._state

    def _read(self, now):
        try:
            status, pending = self._ask("status"), self._ask("pending")
            shield = status.get("shield")
            history = self._read_history(shield, now)
        except Exception as error:  # pywin32 has its own exception type
            self._history = None
            return {"mode": "service", "connected": False,
                    "error": explain(error)}
        return {
            "mode": "service", "connected": True, "shield": shield,
            "prompts": pending.get("shield_prompts", []),
            # These are answered in the tray agent or terminal, so their
            # codes, which approve a device over IPC, stay out of the page.
            "pending": [{k: v for k, v in item.items() if k != "code"}
                        for item in pending.get("pending", [])],
            "history": history}

    def _read_history(self, shield, now):
        boards = [(b["instance"], b["state"], b["rule"])
                  for b in (shield or {}).get("keyboards", [])]
        if self._history is None or boards != self._history_for \
                or now - self._history_at >= HISTORY_TTL_S:
            self._history = self._ask("incidents")
            self._history_for, self._history_at = boards, now
        return self._history

    def audit(self):
        try:
            return self._ask("verify_audit")
        except Exception as error:
            return {"ok": False, "error": explain(error)}


def explain(error):
    if isinstance(error, PermissionError):
        return ("Your account may not talk to the SYMPACT service. Add it to "
                "the sympact-approvers group and log in again.")
    if isinstance(error, (FileNotFoundError, ConnectionRefusedError)):
        return "The SYMPACT service is not running."
    return f"The SYMPACT service did not answer: {error}"
