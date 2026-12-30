
# SYMPACT - Service core (OS-independent)
#
# The privileged service owns the registry, the audit log and enforcement.
# Agents only ask: they list pending devices and forward what the user typed.
# The service issues the 6-digit code and checks the answer itself.
#
# Rules from the plan:
#   - closing, timing out or a wrong answer means Deny; the device stays blocked
#   - a new code after every wrong attempt; 5 wrong answers lock that device
#     out for 15 minutes
#   - approvals only from an authorised peer (console session + approver
#     group on Windows; approver group or root on Linux)
#   - never auto-approve; devices arriving while nobody is logged in queue

import json
import secrets
import threading
import time
import uuid

from analyzer.audit_log import append_event
from analyzer.baseline import (
    approve_device,
    find_duplicates,
    load_baseline,
    revoke_device,
)
from analyzer.crypto_auth import load_key_registry
from analyzer.devices.base import DeviceEvent
from analyzer.evaluate import (
    VERDICT_BLOCK_RISK,
    VERDICT_BLOCK_SPOOF,
    VERDICT_NEEDS_APPROVAL,
    evaluate_device,
)
from analyzer.service.codes import new_code
from analyzer.service.protocol import MAX_MESSAGE

PROMPT_TIMEOUT_S = 60
MAX_ATTEMPTS = 5
LOCKOUT_S = 15 * 60

DISPLAY_FIELDS = ("vendor_id", "product_id", "bcd_device", "manufacturer",
                  "product", "serial", "interface_classes", "port_path")


class PeerInfo:
    """Who is on the other end of the IPC channel (set by the transport)."""

    def __init__(self, user, may_approve, session_ok=True, detail=""):
        self.user = user
        self.may_approve = may_approve
        self.session_ok = session_ok
        self.detail = detail

    def __repr__(self):
        return (f"PeerInfo({self.user!r}, approve={self.may_approve}, "
                f"session_ok={self.session_ok})")


def _clean(value, limit=128):
    """Device strings are attacker-chosen: strip control chars, cap length."""
    if value is None:
        return None
    if isinstance(value, list):
        return [_clean(v, 16) for v in value[:32]]
    text = "".join(ch for ch in str(value) if ch.isprintable())
    return text[:limit]


class ServiceCore:
    def __init__(self, enforcer=None, clock=time.monotonic,
                 timeout_s=PROMPT_TIMEOUT_S):
        self.enforcer = enforcer
        self.clock = clock
        self.timeout_s = timeout_s
        self.pending = {}
        self.lockouts = {}      # record key -> unlock time
        self.attached = {}
        self.lock = threading.RLock()
        self.verifying = threading.Lock()
        self.shield = None      # set by the service when --shield is used

    # ------------------------------------------------------------ events

    @staticmethod
    def _device_key(device):
        return device.get("instance_id") or (
            f"{device.get('vendor_id')}:{device.get('product_id')}"
            f"@{device.get('port_path')}#{device.get('serial')}")

    def log(self, action, device=None, **extra):
        event = {"action": action}
        if device:
            event.update({k: device.get(k) for k in
                          ("vendor_id", "product_id", "serial", "port_path")})
        event.update(extra)
        append_event(event)

    def _tell_shield(self, command, device, reason=""):
        if self.shield:
            self.shield.post(command, device.get("port_path"), reason)

    def shield_approved(self, device):
        """The user confirmed this keyboard through the HID shield."""
        with self.lock:
            approve_device(device, load_baseline(), approver="hid-shield")
            self.drop_pending(device.get("port_path"))

    def drop_pending(self, port):
        """The HID shield already decided about the device on this port."""
        with self.lock:
            for pid, item in list(self.pending.items()):
                if item["device"].get("port_path") == port:
                    del self.pending[pid]

    def shield_revoked(self, device):
        with self.lock:
            revoke_device(device, load_baseline())

    def on_device_event(self, event):
        with self.lock:
            key = self._device_key(event.device)
            if event.action == DeviceEvent.REMOVED:
                self._tell_shield("forget", event.device)
                self.attached.pop(key, None)
                for pid, item in list(self.pending.items()):
                    if item["key"] == key:
                        del self.pending[pid]
                        self.log("DENIED_REMOVED", item["device"])
                return None

            self.attached[key] = event.device
            assessment = evaluate_device(
                event.device, event.transport, load_baseline(),
                load_key_registry(), find_duplicates(list(self.attached.values())))
            verdict = assessment["verdict"]

            if verdict == VERDICT_BLOCK_SPOOF:
                self.log("BLOCKED_SPOOF_SUSPECTED", event.device,
                         crypto_status=assessment["crypto_auth"]["status"])
                self._tell_shield("reject", event.device, verdict)
                if event.device.get("installed") and self.enforcer:
                    self._safe_enforce("contain", event.device)
                return assessment

            if verdict == VERDICT_BLOCK_RISK:
                self.log("BLOCKED_HIGH_RISK", event.device,
                         risk_score=assessment["risk"]["score"])
                self._tell_shield("reject", event.device, verdict)
                if event.device.get("installed") and self.enforcer:
                    self._safe_enforce("contain", event.device)
                return assessment

            if verdict != VERDICT_NEEDS_APPROVAL:
                self.log("TRUSTED_ARRIVAL", event.device, verdict=verdict)
                return assessment

            if self.lockouts.get(key, 0) > self.clock():
                self.log("BLOCKED_LOCKED_OUT", event.device)
                self._tell_shield("reject", event.device, "locked out")
                return assessment

            pending_id = uuid.uuid4().hex[:12]
            self.pending[pending_id] = {
                "id": pending_id,
                "key": key,
                "device": event.device,
                "assessment": assessment,
                "code": new_code(),
                "attempts": 0,
                "created": self.clock(),
            }
            self.log("BLOCKED_PENDING_APPROVAL", event.device,
                     pending_id=pending_id,
                     risk_score=assessment["risk"]["score"])
            return assessment

    def _safe_enforce(self, action, device):
        try:
            return getattr(self.enforcer, action)(device)
        except Exception as error:
            self.log("ENFORCEMENT_ERROR", device, operation=action,
                     error=str(error))
            return None

    def expire(self):
        with self.lock:
            now = self.clock()
            for pid, item in list(self.pending.items()):
                if now - item["created"] > self.timeout_s:
                    del self.pending[pid]
                    self.log("DENIED_TIMEOUT", item["device"])

    # ----------------------------------------------------------- requests

    def handle_request(self, request, peer):
        if not isinstance(request, dict):
            return {"ok": False, "error": "bad request"}
        op = request.get("op")
        if op == "status":
            return self._status()
        if op == "pending":
            return self._pending(peer)
        if op == "decide":
            return self._decide(request, peer)
        if op == "input_anomaly":
            return self._input_anomaly(request, peer)
        if op == "incidents":
            return self._incidents(peer)
        if op == "verify_audit":
            return self._verify_audit(peer)
        return {"ok": False, "error": "unknown op"}

    def _status(self):
        status = {"ok": True, "pending": len(self.pending)}
        if self.shield:
            view = self.shield.view()
            status["shield"] = {k: v for k, v in view.items()
                                if k != "prompts"}
            status["shield"]["keyboards"] = [
                {**board, "product": _clean(board.get("product"))}
                for board in view["keyboards"]]
        if self.enforcer:
            try:
                status["enforcement"] = self.enforcer.status()
            except Exception as error:
                status["enforcement"] = {"error": str(error)}
        return status

    def _shield_prompts(self, peer):
        prompts = []
        for prompt in self.shield.view()["prompts"] if self.shield else []:
            prompts.append(dict(
                prompt, device={f: _clean(prompt["device"].get(f))
                                for f in DISPLAY_FIELDS},
                code=prompt["code"] if peer.may_approve and peer.session_ok
                else None))
        return prompts

    def _incidents(self, peer):
        if not peer.may_approve:
            return {"ok": False, "error": "not authorised"}
        from analyzer.shield.incidents import build_incidents, read_log
        incidents = [
            {**i, "serial": _clean(i.get("serial")),
             "events": i["events"][-10:]}
            for i in build_incidents(read_log())[-20:]]
        # One reply has to fit in one message, so the oldest go first.
        while len(json.dumps(incidents)) > MAX_MESSAGE - 1024:
            del incidents[0]
        return {"ok": True, "incidents": incidents}

    def _verify_audit(self, peer):
        if not peer.may_approve:
            return {"ok": False, "error": "not authorised"}
        if not self.verifying.acquire(blocking=False):
            return {"ok": False, "error": "a check is already running"}
        try:
            from analyzer.audit_log import verify_log
            return {"ok": True, "result": verify_log()}
        finally:
            self.verifying.release()

    def _pending(self, peer):
        self.expire()
        prompts = self._shield_prompts(peer)
        asked = {p["device"]["port_path"] for p in prompts}
        with self.lock:
            items = []
            for item in self.pending.values():
                if item["device"].get("port_path") in asked:
                    continue  # one question per device, the shield's
                assessment = item["assessment"]
                items.append({
                    "id": item["id"],
                    "device": {f: _clean(item["device"].get(f))
                               for f in DISPLAY_FIELDS},
                    "identity_status": assessment["identity_check"]["status"],
                    "reasons": [_clean(r, 200) for r in
                                assessment["identity_check"].get("reasons", [])],
                    "warnings": assessment["interface_warnings"],
                    "duplicate_identity": assessment["duplicate_identity"],
                    "crypto_status": assessment["crypto_auth"]["status"],
                    "risk": assessment["risk"],
                    # Shown to the user to retype. See docs/service.md for
                    # why this is a speed bump, not a strong factor.
                    "code": item["code"],
                    "attempts_left": MAX_ATTEMPTS - item["attempts"],
                    "expires_in": max(0, int(self.timeout_s - (
                        self.clock() - item["created"]))),
                })
            return {"ok": True, "pending": items,
                    "shield_prompts": prompts}

    def _decide(self, request, peer):
        self.expire()
        with self.lock:
            item = self.pending.get(str(request.get("id")))
            if item is None:
                return {"ok": False, "error": "no such pending device"}
            device = item["device"]

            if request.get("decision") != "allow":
                del self.pending[item["id"]]
                self.log("DENIED_BY_USER", device, user=peer.user)
                self._tell_shield("reject", device, "denied by the user")
                return {"ok": True, "result": "denied"}

            if not (peer.may_approve and peer.session_ok):
                self.log("IPC_AUTH_FAILURE", device, user=peer.user,
                         detail=peer.detail)
                return {"ok": False, "error": "not authorised to approve"}

            if secrets.compare_digest(str(request.get("code", "")),
                                      item["code"]):
                del self.pending[item["id"]]
                approve_device(device, load_baseline(), approver=peer.user)
                if self.enforcer:
                    self._safe_enforce("allow", device)
                self.log("APPROVED", device, user=peer.user)
                self._tell_shield("confirm", device, "approved in the agent")
                return {"ok": True, "result": "approved"}

            item["attempts"] += 1
            item["code"] = new_code()  # never let an attacker iterate
            if item["attempts"] >= MAX_ATTEMPTS:
                del self.pending[item["id"]]
                self.lockouts[item["key"]] = self.clock() + LOCKOUT_S
                self.log("DENIED_LOCKOUT", device, user=peer.user)
                self._tell_shield("reject", device, "locked out")
                return {"ok": False, "error": "too many wrong codes; "
                        "device locked out", "result": "locked_out"}
            self.log("DENIED_WRONG_CODE", device, user=peer.user,
                     attempts=item["attempts"])
            return {"ok": False, "error": "wrong code; a new code was issued",
                    "attempts_left": MAX_ATTEMPTS - item["attempts"]}

    def _input_anomaly(self, request, peer):
        """
        The agent saw machine-speed typing. Revoke and contain the device
        that produced it. This only ever removes trust, but it can still be
        abused to disable a keyboard, so it is limited to the console
        session.
        """
        if not peer.session_ok:
            self.log("IPC_AUTH_FAILURE", user=peer.user, op="input_anomaly",
                     detail=peer.detail)
            return {"ok": False, "error": "not from the console session"}

        alarm = request.get("alarm") if isinstance(request.get("alarm"),
                                                   dict) else {}
        vid = str(request.get("vendor_id") or "").lower()[:4]
        pid = str(request.get("product_id") or "").lower()[:4]
        with self.lock:
            matches = [d for d in self.attached.values()
                       if d.get("vendor_id") == vid
                       and d.get("product_id") == pid]
            if len(matches) != 1:
                self.log("INPUT_ANOMALY_UNATTRIBUTED", user=peer.user,
                         vendor_id=vid or None, product_id=pid or None,
                         candidates=len(matches), alarm=alarm)
                return {"ok": True, "result": "logged",
                        "detail": "device not uniquely identified"}
            device = matches[0]
            revoke_device(device, load_baseline())
            if self.enforcer:
                self._safe_enforce("contain", device)
            self.log("BLOCKED_INPUT_ANOMALY", device, user=peer.user,
                     alarm=alarm)
            return {"ok": True, "result": "contained"}
