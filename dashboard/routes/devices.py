import json
from typing import Optional

from fastapi import APIRouter, Depends, Query

from dashboard.auth import get_current_user
from dashboard.database import get_db, get_device_events, get_device_snapshots

router = APIRouter(prefix="/api/devices", tags=["devices"])


@router.get("/")
def list_devices(
    trust_status: Optional[str] = None,
    connected_only: bool = False,
    user: dict = Depends(get_current_user),
):
    devices = get_device_snapshots(trust_status, connected_only)
    for d in devices:
        if isinstance(d.get("interface_classes"), str):
            try:
                d["interface_classes"] = json.loads(d["interface_classes"])
            except (json.JSONDecodeError, TypeError):
                d["interface_classes"] = []
        if isinstance(d.get("metadata"), str):
            try:
                d["metadata"] = json.loads(d["metadata"])
            except (json.JSONDecodeError, TypeError):
                d["metadata"] = {}
        d["is_connected"] = bool(d.get("is_connected"))
    return devices


@router.get("/{device_id}")
def get_device(device_id: int, user: dict = Depends(get_current_user)):
    with get_db() as db:
        row = db.execute(
            "SELECT * FROM device_snapshots WHERE id=?", (device_id,)
        ).fetchone()
    if not row:
        return {"error": "Device not found"}
    device = dict(row)
    if isinstance(device.get("interface_classes"), str):
        try:
            device["interface_classes"] = json.loads(device["interface_classes"])
        except (json.JSONDecodeError, TypeError):
            device["interface_classes"] = []
    device["is_connected"] = bool(device.get("is_connected"))
    return device


@router.get("/{device_id}/events")
def device_events(
    device_id: int,
    limit: int = Query(default=50, le=200),
    user: dict = Depends(get_current_user),
):
    with get_db() as db:
        device = db.execute(
            "SELECT vendor_id, product_id FROM device_snapshots WHERE id=?",
            (device_id,),
        ).fetchone()
        if not device:
            return []
        rows = db.execute(
            "SELECT * FROM device_events "
            "WHERE vendor_id=? AND product_id=? "
            "ORDER BY timestamp DESC LIMIT ?",
            (device["vendor_id"], device["product_id"], limit),
        ).fetchall()
    result = []
    for r in rows:
        entry = dict(r)
        if isinstance(entry.get("evidence"), str):
            try:
                entry["evidence"] = json.loads(entry["evidence"])
            except (json.JSONDecodeError, TypeError):
                entry["evidence"] = []
        result.append(entry)
    return result


@router.get("/{device_id}/risk-history")
def device_risk_history(
    device_id: int,
    limit: int = Query(default=50, le=200),
    user: dict = Depends(get_current_user),
):
    with get_db() as db:
        device = db.execute(
            "SELECT vendor_id, product_id FROM device_snapshots WHERE id=?",
            (device_id,),
        ).fetchone()
        if not device:
            return []
        rows = db.execute(
            "SELECT timestamp, risk_score, risk_status, verdict "
            "FROM device_events "
            "WHERE vendor_id=? AND product_id=? AND risk_score IS NOT NULL "
            "ORDER BY timestamp DESC LIMIT ?",
            (device["vendor_id"], device["product_id"], limit),
        ).fetchall()
    return [dict(r) for r in rows]
