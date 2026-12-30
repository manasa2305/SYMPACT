
# SYMPACT - Tamper-evident audit log
#
# Each line is one JSON event carrying the hash of the previous line and an
# HMAC over its own contents. Editing, deleting or reordering any line breaks
# the chain, and `python -m analyzer.audit_log verify` reports where.
#
# Limits: someone who can read the HMAC key can rewrite the whole log, and
# anyone with write access can truncate it. The key must therefore be
# readable only by the service (root), and security events are also mirrored
# to the OS log (syslog/journald), which an attacker cannot edit as easily.

import hashlib
import hmac
import json
import os
import secrets
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path

from analyzer.paths import data_dir

AUDIT_FILE = data_dir() / "audit_log.jsonl"
KEY_FILE = data_dir() / ".audit_key"

GENESIS = "0" * 64

# Reading the last hash and writing the next line must not interleave.
_APPEND_LOCK = threading.Lock()


def _canonical(event):
    return json.dumps(event, sort_keys=True, separators=(",", ":"))


def load_or_create_key(path=None):
    path = Path(path or KEY_FILE)
    if path.exists():
        return bytes.fromhex(path.read_text(encoding="ascii").strip())

    path.parent.mkdir(parents=True, exist_ok=True)
    key = secrets.token_bytes(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as file:
        file.write(key.hex())
    return key


def _seal(body, key):
    """Return (hash, mac) for an event body that already holds prev_hash."""
    canonical = _canonical(body).encode("utf-8")
    digest = hashlib.sha256(canonical).hexdigest()
    mac = hmac.new(key, canonical, hashlib.sha256).hexdigest()
    return digest, mac


def _last_hash(path):
    if not path.exists():
        return GENESIS, 0
    last, count = None, 0
    with path.open("r", encoding="utf-8") as file:
        for line in file:
            if line.strip():
                last, count = line, count + 1
    if last is None:
        return GENESIS, 0
    try:
        return json.loads(last).get("hash", GENESIS), count
    except json.JSONDecodeError:
        return GENESIS, count


# Distinct Windows Event Log IDs so a SIEM can alert on them.
EVENT_IDS = {
    "BLOCKED": 1001,
    "APPROVED": 1002,
    "DENIED": 1003,
    "REJECTED": 1003,
    "IPC_AUTH_FAILURE": 1004,
    "TAMPER_DETECTED": 1005,
}


def event_id_for(action):
    action = str(action or "")
    for prefix, event_id in EVENT_IDS.items():
        if action.startswith(prefix):
            return event_id
    return 1000


def _mirror_to_os_log(event):
    """Best-effort copy to the Windows Event Log or syslog/journald."""
    if sys.platform.startswith("win"):
        try:
            import win32evtlog
            import win32evtlogutil
            warning = event_id_for(event.get("action")) in (1001, 1004, 1005)
            win32evtlogutil.ReportEvent(
                "SYMPACT", event_id_for(event.get("action")),
                eventType=(win32evtlog.EVENTLOG_WARNING_TYPE if warning
                           else win32evtlog.EVENTLOG_INFORMATION_TYPE),
                strings=[_canonical(event)])
        except Exception:
            pass  # source not registered yet (registered by the service)
        return
    try:
        import syslog
        syslog.openlog("sympact", 0, syslog.LOG_AUTH)
        syslog.syslog(syslog.LOG_NOTICE, _canonical(event))
    except (ImportError, OSError):
        pass


def append_event(event, path=None, key_path=None, mirror=True):
    """Append one event to the chain and return the stored record."""
    with _APPEND_LOCK:
        path = Path(path or AUDIT_FILE)
        path.parent.mkdir(parents=True, exist_ok=True)
        key = load_or_create_key(key_path)

        prev_hash, sequence = _last_hash(path)
        body = dict(event)
        body.setdefault("timestamp", datetime.now(timezone.utc).isoformat())
        body["seq"] = sequence
        body["prev_hash"] = prev_hash
        digest, mac = _seal(body, key)

        record = dict(body, hash=digest, mac=mac)
        with path.open("a", encoding="utf-8") as file:
            file.write(json.dumps(record) + "\n")

    if mirror:
        _mirror_to_os_log(record)
    return record


def verify_log(path=None, key_path=None):
    """
    Check every line of the chain. Returns a dict with ok, entries and,
    on failure, the 1-based line number and the reason.
    """
    path = Path(path or AUDIT_FILE)
    if not path.exists():
        return {"ok": True, "entries": 0}

    key = load_or_create_key(key_path)
    expected_prev = GENESIS
    entries = 0

    with path.open("r", encoding="utf-8") as file:
        for line_no, line in enumerate(file, start=1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                return _fail(line_no, entries, "Line is not valid JSON.")

            stored_hash = record.pop("hash", None)
            stored_mac = record.pop("mac", None)
            if record.get("seq") != entries:
                return _fail(line_no, entries,
                             "Sequence number out of order (line removed "
                             "or inserted).")
            if record.get("prev_hash") != expected_prev:
                return _fail(line_no, entries,
                             "Chain broken: previous hash does not match.")

            digest, mac = _seal(record, key)
            if stored_hash != digest:
                return _fail(line_no, entries, "Content was modified.")
            if not hmac.compare_digest(str(stored_mac), mac):
                return _fail(line_no, entries,
                             "HMAC invalid (forged or wrong key).")

            expected_prev = digest
            entries += 1

    return {"ok": True, "entries": entries}


def _fail(line_no, entries, reason):
    return {"ok": False, "entries": entries, "line": line_no,
            "reason": reason}


def main(argv):
    if len(argv) >= 2 and argv[1] == "verify":
        path = argv[2] if len(argv) > 2 else None
        # The key lives next to the log it protects.
        key_path = Path(path).parent / ".audit_key" if path else None
        result = verify_log(path, key_path)
        if result["ok"]:
            print(f"Audit log OK: {result['entries']} entries verified.")
            return 0
        print(f"TAMPERING DETECTED at line {result['line']}: "
              f"{result['reason']}")
        _mirror_to_os_log({"action": "TAMPER_DETECTED", **result})
        return 1
    print("Usage: python -m analyzer.audit_log verify [path]")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
