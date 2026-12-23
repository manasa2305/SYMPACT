from fastapi import APIRouter, Depends

from dashboard.auth import get_current_user
from dashboard.database import (
    get_db,
    get_device_events,
    get_overview_stats,
    get_threat_alerts,
)

router = APIRouter(prefix="/api/overview", tags=["overview"])


@router.get("/stats")
def overview_stats(user: dict = Depends(get_current_user)):
    stats = get_overview_stats()

    unresolved = stats["unresolved_alerts"]
    if unresolved >= 5:
        stats["threat_level"] = "CRITICAL"
    elif unresolved >= 2:
        stats["threat_level"] = "HIGH"
    elif unresolved >= 1:
        stats["threat_level"] = "MEDIUM"
    else:
        stats["threat_level"] = "LOW"

    stats["system_health"] = "OPERATIONAL"
    return stats


@router.get("/recent-events")
def recent_events(limit: int = 10, user: dict = Depends(get_current_user)):
    return get_device_events(limit=min(limit, 50))


@router.get("/recent-alerts")
def recent_alerts(limit: int = 10, user: dict = Depends(get_current_user)):
    return get_threat_alerts(limit=min(limit, 50), unresolved_only=True)


@router.get("/charts/events-timeline")
def events_timeline(hours: int = 24, user: dict = Depends(get_current_user)):
    with get_db() as db:
        rows = db.execute(
            """SELECT strftime('%Y-%m-%dT%H:00:00', timestamp) as hour,
                      event_type, COUNT(*) as count
               FROM device_events
               WHERE timestamp >= datetime('now', ?)
               GROUP BY hour, event_type
               ORDER BY hour""",
            (f"-{min(hours, 168)} hours",),
        ).fetchall()
    return [dict(r) for r in rows]


@router.get("/charts/risk-distribution")
def risk_distribution(user: dict = Depends(get_current_user)):
    with get_db() as db:
        rows = db.execute(
            """SELECT
                 CASE
                   WHEN risk_score >= 60 THEN 'HIGH'
                   WHEN risk_score >= 25 THEN 'MEDIUM'
                   ELSE 'LOW'
                 END as level,
                 COUNT(*) as count
               FROM device_snapshots
               GROUP BY level"""
        ).fetchall()
    return [dict(r) for r in rows]


@router.get("/charts/trust-distribution")
def trust_distribution(user: dict = Depends(get_current_user)):
    with get_db() as db:
        rows = db.execute(
            "SELECT trust_status, COUNT(*) as count "
            "FROM device_snapshots GROUP BY trust_status"
        ).fetchall()
    return [dict(r) for r in rows]
