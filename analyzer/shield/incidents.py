# SYMPACT - Group audit records into one incident per connected keyboard
#
#   python -m analyzer.shield.incidents [audit_log.jsonl]

import json
import sys
from pathlib import Path

from analyzer.audit_log import AUDIT_FILE, verify_log

EVENT_FIELDS = ("timestamp", "action", "state", "rule", "observed", "limit",
                "reason", "enforced", "capability")


def read_log(path=None):
    """Every readable record. Whether the chain is intact is verify_log's job."""
    path = Path(path or AUDIT_FILE)
    if not path.exists():
        return []
    records = []
    with path.open(encoding="utf-8") as file:
        for line in file:
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return records


def build_incidents(records):
    incidents = {}
    for record in records:
        instance = record.get("instance")
        if not instance:
            continue
        incident = incidents.setdefault(instance, {
            "instance": instance, "started": record.get("timestamp"),
            "events": [], "outcome": None, "keys": {}})
        for field in ("vendor_id", "product_id", "serial", "port_path",
                      "identity_verdict", "changed_fields", "behaviour",
                      "keys"):
            if record.get(field) is not None:
                incident[field] = record[field]
        # Unplugging ends the incident but does not change how it went.
        if record.get("state") not in (None, "removed"):
            incident["outcome"] = record["state"]
        incident["ended"] = record.get("timestamp") \
            if record.get("state") == "removed" else None
        incident["events"].append(
            {f: record[f] for f in EVENT_FIELDS if record.get(f) is not None})
    return list(incidents.values())


def unclean_stop(records):
    """Time of the last record if the shield stopped without saying so."""
    running = False
    for record in records:
        if record.get("action") == "SHIELD_STARTED":
            running = True
        elif record.get("action") == "SHIELD_STOPPED":
            running = False
    return records[-1].get("timestamp") if running else None


def print_incidents(incidents):
    if not incidents:
        print("No incidents recorded.")
    for item in incidents:
        print(f"\n{item['instance']}  {item.get('vendor_id')}:"
              f"{item.get('product_id')}  {item.get('identity_verdict')}  "
              f"-> {item['outcome']}")
        for event in item["events"]:
            detail = " ".join(
                f"{name}={event[name]}" for name in
                ("rule", "observed", "limit", "capability") if name in event)
            print(f"  {event.get('timestamp')}  {event.get('action')}  "
                  f"{detail}  {event.get('reason', '')}")
        print(f"  keys: {item['keys']}")


def main(argv):
    path = argv[1] if len(argv) > 1 else None
    key_path = Path(path).parent / ".audit_key" if path else None
    print_incidents(build_incidents(read_log(path)))
    result = verify_log(path, key_path)
    print("\nAudit chain: " + (
        f"verified, {result['entries']} entries" if result["ok"]
        else f"BROKEN at line {result['line']}: {result['reason']}"))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
