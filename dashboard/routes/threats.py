import json
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query

from dashboard.auth import get_current_user, require_role
from dashboard.database import get_db
from dashboard.models import AlertResolve

router = APIRouter(prefix="/api/threats", tags=["threats"])


@router.get("/alerts")
def list_alerts(
    severity: Optional[str] = None,
    resolved: Optional[bool] = None,
    limit: int = Query(default=50, le=200),
    offset: int = Query(default=0, ge=0),
    user: dict = Depends(get_current_user),
):
    with get_db() as db:
        query = "SELECT * FROM threat_alerts WHERE 1=1"
        params: list = []
        if severity:
            query += " AND severity=?"
            params.append(severity)
        if resolved is not None:
            query += " AND is_resolved=?"
            params.append(int(resolved))
        query += " ORDER BY timestamp DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])
        rows = db.execute(query, params).fetchall()
    result = []
    for r in rows:
        entry = dict(r)
        if isinstance(entry.get("evidence"), str):
            try:
                entry["evidence"] = json.loads(entry["evidence"])
            except (json.JSONDecodeError, TypeError):
                entry["evidence"] = []
        entry["resolved"] = bool(entry.get("is_resolved"))
        entry["created_at"] = entry.get("timestamp", "")
        entry["vendor_id"] = entry.get("device_vendor_id", "")
        entry["product_id"] = entry.get("device_product_id", "")
        result.append(entry)
    return result


@router.get("/alerts/{alert_id}")
def get_alert(alert_id: int, user: dict = Depends(get_current_user)):
    with get_db() as db:
        row = db.execute(
            "SELECT * FROM threat_alerts WHERE id=?", (alert_id,)
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Alert not found")
    entry = dict(row)
    if isinstance(entry.get("evidence"), str):
        try:
            entry["evidence"] = json.loads(entry["evidence"])
        except (json.JSONDecodeError, TypeError):
            entry["evidence"] = []
    entry["resolved"] = bool(entry.get("is_resolved"))
    entry["created_at"] = entry.get("timestamp", "")
    entry["vendor_id"] = entry.get("device_vendor_id", "")
    entry["product_id"] = entry.get("device_product_id", "")
    return entry


@router.put("/alerts/{alert_id}/resolve")
def resolve_alert(
    alert_id: int,
    body: AlertResolve,
    user: dict = Depends(require_role(["admin", "analyst"])),
):
    with get_db() as db:
        existing = db.execute(
            "SELECT id FROM threat_alerts WHERE id=?", (alert_id,)
        ).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Alert not found")
        from datetime import datetime, timezone
        db.execute(
            "UPDATE threat_alerts SET is_resolved=1, resolved_by=?, "
            "resolved_at=? WHERE id=?",
            (user["username"], datetime.now(timezone.utc).isoformat(), alert_id),
        )
        db.commit()
    return {"status": "resolved", "alert_id": alert_id}


@router.get("/summary")
def threat_summary(user: dict = Depends(get_current_user)):
    with get_db() as db:
        total = db.execute("SELECT COUNT(*) as c FROM threat_alerts").fetchone()["c"]
        unresolved = db.execute(
            "SELECT COUNT(*) as c FROM threat_alerts WHERE is_resolved=0"
        ).fetchone()["c"]
        by_severity = db.execute(
            "SELECT severity, COUNT(*) as count FROM threat_alerts "
            "WHERE is_resolved=0 GROUP BY severity"
        ).fetchall()
        by_type = db.execute(
            "SELECT alert_type, COUNT(*) as count FROM threat_alerts "
            "WHERE is_resolved=0 GROUP BY alert_type"
        ).fetchall()
        recent = db.execute(
            "SELECT * FROM threat_alerts ORDER BY timestamp DESC LIMIT 5"
        ).fetchall()
    recent_list = []
    for r in recent:
        entry = dict(r)
        if isinstance(entry.get("evidence"), str):
            try:
                entry["evidence"] = json.loads(entry["evidence"])
            except (json.JSONDecodeError, TypeError):
                entry["evidence"] = []
        entry["resolved"] = bool(entry.get("is_resolved"))
        entry["created_at"] = entry.get("timestamp", "")
        entry["vendor_id"] = entry.get("device_vendor_id", "")
        entry["product_id"] = entry.get("device_product_id", "")
        recent_list.append(entry)
    return {
        "total_alerts": total,
        "unresolved": unresolved,
        "by_severity": {r["severity"]: r["count"] for r in by_severity},
        "by_type": {r["alert_type"]: r["count"] for r in by_type},
        "recent": recent_list,
    }


@router.get("/detection-rules")
def detection_rules(user: dict = Depends(get_current_user)):
    from analyzer.timing.detector import KeystrokeDetector

    defaults = KeystrokeDetector()
    return {
        "keystroke_timing": {
            "fast_ms": defaults.fast_ms,
            "fast_run": defaults.fast_run,
            "burst_keys": defaults.burst_keys,
            "burst_window_ms": defaults.burst_window_ms,
        },
        "risk_weights": {
            "unexpected_hid": 20,
            "automatic_input": 25,
            "identity_changed": 20,
            "suspicious_process": 25,
            "unexpected_network": 15,
            "duplicate_identity": 40,
            "crypto_auth_failed": 60,
            "ml_anomaly_detected": 15,
            "threat_intel_flagged": 10,
        },
        "risk_thresholds": {
            "HIGH_RISK": 60,
            "SUSPICIOUS": 25,
            "LOW_RISK": 0,
        },
    }
