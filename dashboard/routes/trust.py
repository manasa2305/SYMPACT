import json

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from dashboard.auth import get_current_user, require_role
from dashboard.bridge import on_trust_decision
from dashboard.database import get_db

router = APIRouter(prefix="/api/trust", tags=["trust"])


class TrustDecision(BaseModel):
    action: str  # "approve" or "revoke"
    reason: str = ""


@router.get("/registry")
def get_trust_registry(user: dict = Depends(get_current_user)):
    with get_db() as db:
        rows = db.execute(
            "SELECT * FROM device_snapshots ORDER BY last_seen DESC"
        ).fetchall()
    result = []
    for r in rows:
        d = dict(r)
        if isinstance(d.get("interface_classes"), str):
            try:
                d["interface_classes"] = json.loads(d["interface_classes"])
            except (json.JSONDecodeError, TypeError):
                d["interface_classes"] = []
        d["is_connected"] = bool(d.get("is_connected"))
        result.append(d)
    return result


@router.get("/pending")
def get_pending_devices(user: dict = Depends(get_current_user)):
    with get_db() as db:
        rows = db.execute(
            "SELECT * FROM device_snapshots WHERE trust_status='pending' "
            "ORDER BY last_seen DESC"
        ).fetchall()
    result = []
    for r in rows:
        d = dict(r)
        if isinstance(d.get("interface_classes"), str):
            try:
                d["interface_classes"] = json.loads(d["interface_classes"])
            except (json.JSONDecodeError, TypeError):
                d["interface_classes"] = []
        d["is_connected"] = bool(d.get("is_connected"))
        result.append(d)
    return result


@router.post("/decide/{device_id}")
def trust_decision(
    device_id: int,
    body: TrustDecision,
    user: dict = Depends(require_role(["admin", "analyst"])),
):
    if body.action not in ("approve", "revoke"):
        raise HTTPException(
            status_code=400, detail="Action must be 'approve' or 'revoke'"
        )
    with get_db() as db:
        device = db.execute(
            "SELECT * FROM device_snapshots WHERE id=?", (device_id,)
        ).fetchone()
        if not device:
            raise HTTPException(status_code=404, detail="Device not found")
        new_status = "trusted" if body.action == "approve" else "revoked"
        db.execute(
            "UPDATE device_snapshots SET trust_status=? WHERE id=?",
            (new_status, device_id),
        )
        db.commit()
    on_trust_decision(
        vendor_id=device["vendor_id"],
        product_id=device["product_id"],
        serial=device["serial"] or "",
        action=body.action,
        decided_by=user["username"],
        reason=body.reason,
    )
    return {
        "status": "success",
        "device_id": device_id,
        "new_trust_status": new_status,
    }


@router.get("/stats")
def trust_stats(user: dict = Depends(get_current_user)):
    with get_db() as db:
        total = db.execute(
            "SELECT COUNT(*) as c FROM device_snapshots"
        ).fetchone()["c"]
        by_status = db.execute(
            "SELECT trust_status, COUNT(*) as count FROM device_snapshots "
            "GROUP BY trust_status"
        ).fetchall()
        recent_decisions = db.execute(
            "SELECT * FROM device_events "
            "WHERE event_type IN ('trust_approved', 'trust_revoked') "
            "ORDER BY timestamp DESC LIMIT 10"
        ).fetchall()
    return {
        "total_devices": total,
        "by_status": {r["trust_status"]: r["count"] for r in by_status},
        "recent_decisions": [dict(r) for r in recent_decisions],
    }
