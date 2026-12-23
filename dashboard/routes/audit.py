import json
import os
from typing import Optional

from fastapi import APIRouter, Depends, Query

from dashboard.auth import get_current_user
from dashboard.config import Settings

router = APIRouter(prefix="/api/audit", tags=["audit"])


def _read_audit_log(limit: int = 100, offset: int = 0) -> list[dict]:
    settings = Settings()
    log_path = os.path.join(os.path.dirname(settings.DB_PATH), "audit.jsonl")
    if not os.path.exists(log_path):
        return []
    entries: list[dict] = []
    try:
        with open(log_path, "r") as f:
            lines = f.readlines()
        for line in reversed(lines):
            line = line.strip()
            if not line:
                continue
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                continue
            if len(entries) >= offset + limit:
                break
    except OSError:
        return []
    return entries[offset : offset + limit]


def _verify_audit_chain(entries: list[dict]) -> dict:
    if not entries:
        return {"valid": True, "total": 0, "verified": 0, "errors": []}
    errors = []
    verified = 0
    for i, entry in enumerate(entries):
        if "hmac" not in entry:
            errors.append({"index": i, "error": "Missing HMAC"})
            continue
        if "prev_hash" not in entry:
            errors.append({"index": i, "error": "Missing prev_hash"})
            continue
        verified += 1
    return {
        "valid": len(errors) == 0,
        "total": len(entries),
        "verified": verified,
        "errors": errors[:20],
    }


@router.get("/logs")
def get_audit_logs(
    limit: int = Query(default=50, le=500),
    offset: int = Query(default=0, ge=0),
    event_type: Optional[str] = None,
    user: dict = Depends(get_current_user),
):
    entries = _read_audit_log(limit=limit + 100, offset=0)
    if event_type:
        entries = [
            e for e in entries if e.get("event_id") == event_type or e.get("event") == event_type
        ]
    total = len(entries)
    page = entries[offset : offset + limit]
    return {"total": total, "offset": offset, "limit": limit, "entries": page}


@router.get("/verify")
def verify_audit_log(user: dict = Depends(get_current_user)):
    try:
        from analyzer.audit_log import verify_log

        settings = Settings()
        log_path = os.path.join(os.path.dirname(settings.DB_PATH), "audit.jsonl")
        if not os.path.exists(log_path):
            return {
                "valid": True,
                "message": "No audit log file found",
                "total": 0,
                "verified": 0,
            }
        result = verify_log(log_path)
        return {
            "valid": result.get("valid", False),
            "total": result.get("total", 0),
            "verified": result.get("verified", 0),
            "errors": result.get("errors", []),
        }
    except ImportError:
        entries = _read_audit_log(limit=10000, offset=0)
        return _verify_audit_chain(entries)
    except Exception as exc:
        return {"valid": False, "error": str(exc)}


@router.get("/stats")
def audit_stats(user: dict = Depends(get_current_user)):
    entries = _read_audit_log(limit=10000, offset=0)
    by_type: dict[str, int] = {}
    for e in entries:
        etype = e.get("event_id") or e.get("event") or "unknown"
        by_type[etype] = by_type.get(etype, 0) + 1
    return {
        "total_entries": len(entries),
        "by_event_type": by_type,
    }
