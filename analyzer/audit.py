
# SYMPACT - Audit Log (JSON Lines)
#
# Every event is one JSON object per line in reports/audit_log.jsonl.
# Only the fixed fields below are written. Device data is reduced to its
# identifier and fingerprint, and text is cleaned of control characters, so
# that descriptor strings from an untrusted device cannot inject log lines or
# terminal escape sequences. Keystrokes, credentials and other user input are
# never passed to this module.

import json
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
REPORT_DIR = BASE_DIR / "reports"
AUDIT_FILE = REPORT_DIR / "audit_log.jsonl"

MAX_TEXT_LENGTH = 200

AUDIT_FIELDS = (
    "timestamp",
    "event",
    "device_id",
    "fingerprint",
    "previous_state",
    "requested_state",
    "resulting_state",
    "trust_decision",
    "risk_score",
    "gate_mode",
    "gate_ack",
    "simulated",
    "hardware_confirmed",
    "error",
)


def clean_text(value, limit=MAX_TEXT_LENGTH):
    """Make a value safe to log or print: printable characters only, truncated."""
    if value is None:
        return None
    text = "".join(ch for ch in str(value) if ch.isprintable())
    return text[:limit]


def device_identifier(device):
    if not device:
        return None
    vendor = device.get("vendor_id")
    product = device.get("product_id")
    if vendor is None and product is None:
        return None
    return clean_text(f"{vendor}:{product}", 20)


def build_event(event, device=None, previous_state=None, requested_state=None,
                trust_decision=None, risk_score=None, gate_status=None,
                error=None):
    """Return an audit record containing every field in AUDIT_FIELDS."""
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": clean_text(event, 64),
        "device_id": device_identifier(device),
        "fingerprint": clean_text((device or {}).get("fingerprint"), 64),
        "previous_state": previous_state,
        "requested_state": requested_state,
        "resulting_state": None,
        "trust_decision": trust_decision,
        "risk_score": risk_score,
        "gate_mode": None,
        "gate_ack": None,
        "simulated": None,
        "hardware_confirmed": None,
        "error": clean_text(error),
    }

    if gate_status is not None:
        record["resulting_state"] = gate_status.state
        record["gate_mode"] = gate_status.mode
        record["gate_ack"] = clean_text(gate_status.acknowledgement, 64)
        record["simulated"] = gate_status.simulated
        record["hardware_confirmed"] = gate_status.hardware_confirmed
        if record["requested_state"] is None:
            record["requested_state"] = gate_status.requested_state
        if record["error"] is None:
            record["error"] = clean_text(gate_status.error)

    return record


def write_event(record, path=None):
    path = Path(path) if path is not None else AUDIT_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as file:
        file.write(json.dumps(record, sort_keys=True) + "\n")
    return record


def log_audit_event(event, path=None, **fields):
    """Build and append one audit event. Returns the written record."""
    return write_event(build_event(event, **fields), path=path)
