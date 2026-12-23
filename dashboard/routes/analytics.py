import json
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query

from dashboard.auth import get_current_user
from dashboard.database import get_db

router = APIRouter(prefix="/api/analytics", tags=["analytics"])


@router.get("/device-activity")
def device_activity(
    days: int = Query(default=30, le=90),
    user: dict = Depends(get_current_user),
):
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    with get_db() as db:
        daily = db.execute(
            "SELECT DATE(timestamp) as day, COUNT(*) as count "
            "FROM device_events WHERE timestamp>=? "
            "GROUP BY DATE(timestamp) ORDER BY day",
            (cutoff,),
        ).fetchall()
        by_type = db.execute(
            "SELECT event_type, COUNT(*) as count "
            "FROM device_events WHERE timestamp>=? "
            "GROUP BY event_type",
            (cutoff,),
        ).fetchall()
    return {
        "period_days": days,
        "daily_events": [dict(r) for r in daily],
        "by_event_type": {r["event_type"]: r["count"] for r in by_type},
    }


@router.get("/risk-trends")
def risk_trends(
    days: int = Query(default=30, le=90),
    user: dict = Depends(get_current_user),
):
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    with get_db() as db:
        daily_risk = db.execute(
            "SELECT DATE(timestamp) as day, "
            "AVG(risk_score) as avg_score, "
            "MAX(risk_score) as max_score, "
            "COUNT(*) as events "
            "FROM device_events WHERE timestamp>=? AND risk_score IS NOT NULL "
            "GROUP BY DATE(timestamp) ORDER BY day",
            (cutoff,),
        ).fetchall()
        by_status = db.execute(
            "SELECT risk_status, COUNT(*) as count "
            "FROM device_events WHERE timestamp>=? AND risk_status IS NOT NULL "
            "GROUP BY risk_status",
            (cutoff,),
        ).fetchall()
    return {
        "period_days": days,
        "daily_risk": [dict(r) for r in daily_risk],
        "by_risk_status": {r["risk_status"]: r["count"] for r in by_status},
    }


@router.get("/threat-intel")
def threat_intel_stats(user: dict = Depends(get_current_user)):
    with get_db() as db:
        total_alerts = db.execute(
            "SELECT COUNT(*) as c FROM threat_alerts WHERE alert_type='threat_intel'"
        ).fetchone()["c"]
        intel_events = db.execute(
            "SELECT * FROM device_events "
            "WHERE evidence LIKE '%threat_intel%' "
            "ORDER BY timestamp DESC LIMIT 20"
        ).fetchall()
    results = []
    for r in intel_events:
        entry = dict(r)
        if isinstance(entry.get("evidence"), str):
            try:
                entry["evidence"] = json.loads(entry["evidence"])
            except (json.JSONDecodeError, TypeError):
                entry["evidence"] = []
        results.append(entry)
    return {
        "total_intel_alerts": total_alerts,
        "recent_intel_events": results,
    }


@router.get("/ml-detections")
def ml_detection_stats(user: dict = Depends(get_current_user)):
    with get_db() as db:
        total_alerts = db.execute(
            "SELECT COUNT(*) as c FROM threat_alerts WHERE alert_type='ml_anomaly'"
        ).fetchone()["c"]
        ml_events = db.execute(
            "SELECT * FROM device_events "
            "WHERE evidence LIKE '%ml_anomaly%' "
            "ORDER BY timestamp DESC LIMIT 20"
        ).fetchall()
    results = []
    for r in ml_events:
        entry = dict(r)
        if isinstance(entry.get("evidence"), str):
            try:
                entry["evidence"] = json.loads(entry["evidence"])
            except (json.JSONDecodeError, TypeError):
                entry["evidence"] = []
        results.append(entry)
    return {
        "total_ml_alerts": total_alerts,
        "recent_ml_events": results,
    }


@router.get("/report")
def generate_report(
    days: int = Query(default=30, le=90),
    user: dict = Depends(get_current_user),
):
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    with get_db() as db:
        total_events = db.execute(
            "SELECT COUNT(*) as c FROM device_events WHERE timestamp>=?",
            (cutoff,),
        ).fetchone()["c"]
        total_alerts = db.execute(
            "SELECT COUNT(*) as c FROM threat_alerts WHERE timestamp>=?",
            (cutoff,),
        ).fetchone()["c"]
        unresolved_alerts = db.execute(
            "SELECT COUNT(*) as c FROM threat_alerts "
            "WHERE timestamp>=? AND is_resolved=0",
            (cutoff,),
        ).fetchone()["c"]
        unique_devices = db.execute(
            "SELECT COUNT(DISTINCT vendor_id || ':' || product_id) as c "
            "FROM device_events WHERE timestamp>=?",
            (cutoff,),
        ).fetchone()["c"]
        high_risk = db.execute(
            "SELECT COUNT(*) as c FROM device_events "
            "WHERE timestamp>=? AND risk_status='HIGH_RISK'",
            (cutoff,),
        ).fetchone()["c"]
        top_risky = db.execute(
            "SELECT vendor_id, product_id, device_name as product_name, "
            "COUNT(*) as events, MAX(risk_score) as max_risk "
            "FROM device_events WHERE timestamp>=? AND risk_score IS NOT NULL "
            "GROUP BY vendor_id, product_id "
            "ORDER BY max_risk DESC LIMIT 10",
            (cutoff,),
        ).fetchall()
    return {
        "report_period_days": days,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "total_events": total_events,
            "total_alerts": total_alerts,
            "unresolved_alerts": unresolved_alerts,
            "unique_devices": unique_devices,
            "high_risk_events": high_risk,
        },
        "top_risky_devices": [dict(r) for r in top_risky],
        "synthetic_data_notice": (
            "This report may contain results from synthetic evaluation data. "
            "Verify data sources before making operational decisions."
        ),
    }
