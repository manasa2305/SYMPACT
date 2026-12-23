import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from dashboard.config import settings

_local = threading.local()


def _get_connection() -> sqlite3.Connection:
    conn = getattr(_local, "conn", None)
    if conn is None:
        settings.DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(settings.DB_PATH), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        _local.conn = conn
    return conn


@contextmanager
def get_db():
    conn = _get_connection()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise


def init_db():
    with get_db() as db:
        db.executescript(SCHEMA)


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    email TEXT UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'viewer',
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    last_login TEXT
);

CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    token_hash TEXT UNIQUE NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS device_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    vendor_id TEXT,
    product_id TEXT,
    serial TEXT,
    port_path TEXT,
    device_name TEXT,
    risk_score INTEGER,
    risk_status TEXT,
    verdict TEXT,
    evidence TEXT,
    timestamp TEXT NOT NULL,
    raw_data TEXT
);

CREATE TABLE IF NOT EXISTS threat_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    device_vendor_id TEXT,
    device_product_id TEXT,
    device_name TEXT,
    description TEXT NOT NULL,
    evidence TEXT,
    risk_score INTEGER,
    detection_sources TEXT,
    recommended_action TEXT,
    is_resolved INTEGER NOT NULL DEFAULT 0,
    resolved_by TEXT,
    resolved_at TEXT,
    timestamp TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS device_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    vendor_id TEXT NOT NULL,
    product_id TEXT NOT NULL,
    serial TEXT,
    port_path TEXT,
    device_name TEXT,
    manufacturer TEXT,
    interface_classes TEXT,
    trust_status TEXT NOT NULL,
    risk_score INTEGER,
    last_seen TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    is_connected INTEGER NOT NULL DEFAULT 1,
    metadata TEXT
);

CREATE TABLE IF NOT EXISTS analytics_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    snapshot_type TEXT NOT NULL,
    data TEXT NOT NULL,
    timestamp TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_device_events_timestamp ON device_events(timestamp);
CREATE INDEX IF NOT EXISTS idx_device_events_type ON device_events(event_type);
CREATE INDEX IF NOT EXISTS idx_threat_alerts_timestamp ON threat_alerts(timestamp);
CREATE INDEX IF NOT EXISTS idx_threat_alerts_severity ON threat_alerts(severity);
CREATE INDEX IF NOT EXISTS idx_device_snapshots_trust ON device_snapshots(trust_status);
"""


def insert_device_event(event: dict) -> int:
    with get_db() as db:
        cursor = db.execute(
            """INSERT INTO device_events
               (event_type, vendor_id, product_id, serial, port_path,
                device_name, risk_score, risk_status, verdict, evidence,
                timestamp, raw_data)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                event.get("event_type", "unknown"),
                event.get("vendor_id"),
                event.get("product_id"),
                event.get("serial"),
                event.get("port_path"),
                event.get("device_name"),
                event.get("risk_score"),
                event.get("risk_status"),
                event.get("verdict"),
                json.dumps(event.get("evidence", [])),
                event.get("timestamp", datetime.now(timezone.utc).isoformat()),
                json.dumps(event.get("raw_data", {})),
            ),
        )
        return cursor.lastrowid


def insert_threat_alert(alert: dict) -> int:
    with get_db() as db:
        cursor = db.execute(
            """INSERT INTO threat_alerts
               (alert_type, severity, device_vendor_id, device_product_id,
                device_name, description, evidence, risk_score,
                detection_sources, recommended_action, timestamp)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                alert["alert_type"],
                alert["severity"],
                alert.get("device_vendor_id"),
                alert.get("device_product_id"),
                alert.get("device_name"),
                alert["description"],
                json.dumps(alert.get("evidence", [])),
                alert.get("risk_score"),
                json.dumps(alert.get("detection_sources", [])),
                alert.get("recommended_action"),
                alert.get("timestamp", datetime.now(timezone.utc).isoformat()),
            ),
        )
        return cursor.lastrowid


def get_device_events(
    limit: int = 50,
    offset: int = 0,
    event_type: Optional[str] = None,
    since: Optional[str] = None,
) -> list[dict]:
    with get_db() as db:
        query = "SELECT * FROM device_events WHERE 1=1"
        params: list = []
        if event_type:
            query += " AND event_type = ?"
            params.append(event_type)
        if since:
            query += " AND timestamp >= ?"
            params.append(since)
        query += " ORDER BY timestamp DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])
        rows = db.execute(query, params).fetchall()
        return [dict(r) for r in rows]


def get_threat_alerts(
    limit: int = 50,
    offset: int = 0,
    severity: Optional[str] = None,
    unresolved_only: bool = False,
) -> list[dict]:
    with get_db() as db:
        query = "SELECT * FROM threat_alerts WHERE 1=1"
        params: list = []
        if severity:
            query += " AND severity = ?"
            params.append(severity)
        if unresolved_only:
            query += " AND is_resolved = 0"
        query += " ORDER BY timestamp DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])
        rows = db.execute(query, params).fetchall()
        return [dict(r) for r in rows]


def get_overview_stats() -> dict:
    with get_db() as db:
        total = db.execute(
            "SELECT COUNT(*) FROM device_snapshots").fetchone()[0]
        connected = db.execute(
            "SELECT COUNT(*) FROM device_snapshots WHERE is_connected=1"
        ).fetchone()[0]
        trusted = db.execute(
            "SELECT COUNT(*) FROM device_snapshots WHERE trust_status='TRUSTED'"
        ).fetchone()[0]
        blocked = db.execute(
            "SELECT COUNT(*) FROM device_snapshots WHERE trust_status='BLOCKED'"
        ).fetchone()[0]
        pending = db.execute(
            "SELECT COUNT(*) FROM device_snapshots "
            "WHERE trust_status='PENDING_APPROVAL'"
        ).fetchone()[0]
        unresolved = db.execute(
            "SELECT COUNT(*) FROM threat_alerts WHERE is_resolved=0"
        ).fetchone()[0]
        recent_events = db.execute(
            "SELECT COUNT(*) FROM device_events "
            "WHERE timestamp >= datetime('now', '-24 hours')"
        ).fetchone()[0]
        return {
            "total_devices": total,
            "connected_devices": connected,
            "trusted_devices": trusted,
            "blocked_devices": blocked,
            "pending_approval": pending,
            "unresolved_alerts": unresolved,
            "events_24h": recent_events,
        }


def upsert_device_snapshot(device: dict):
    with get_db() as db:
        vid = device.get("vendor_id", "")
        pid = device.get("product_id", "")
        serial = device.get("serial")
        port = device.get("port_path")
        now = datetime.now(timezone.utc).isoformat()

        existing = db.execute(
            "SELECT id FROM device_snapshots "
            "WHERE vendor_id=? AND product_id=? AND "
            "(serial=? OR (serial IS NULL AND ? IS NULL))",
            (vid, pid, serial, serial),
        ).fetchone()

        if existing:
            db.execute(
                """UPDATE device_snapshots SET
                   port_path=?, device_name=?, manufacturer=?,
                   interface_classes=?, trust_status=?, risk_score=?,
                   last_seen=?, is_connected=?, metadata=?
                   WHERE id=?""",
                (
                    port,
                    device.get("product"),
                    device.get("manufacturer"),
                    json.dumps(device.get("interface_classes", [])),
                    device.get("trust_status", "UNKNOWN"),
                    device.get("risk_score"),
                    now,
                    1,
                    json.dumps(device.get("metadata", {})),
                    existing["id"],
                ),
            )
        else:
            db.execute(
                """INSERT INTO device_snapshots
                   (vendor_id, product_id, serial, port_path, device_name,
                    manufacturer, interface_classes, trust_status, risk_score,
                    last_seen, first_seen, is_connected, metadata)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)""",
                (
                    vid, pid, serial, port,
                    device.get("product"),
                    device.get("manufacturer"),
                    json.dumps(device.get("interface_classes", [])),
                    device.get("trust_status", "UNKNOWN"),
                    device.get("risk_score"),
                    now, now,
                    json.dumps(device.get("metadata", {})),
                ),
            )


def mark_device_disconnected(vendor_id: str, product_id: str,
                             serial: Optional[str] = None):
    with get_db() as db:
        if serial:
            db.execute(
                "UPDATE device_snapshots SET is_connected=0 "
                "WHERE vendor_id=? AND product_id=? AND serial=?",
                (vendor_id, product_id, serial),
            )
        else:
            db.execute(
                "UPDATE device_snapshots SET is_connected=0 "
                "WHERE vendor_id=? AND product_id=?",
                (vendor_id, product_id),
            )


def get_device_snapshots(
    trust_status: Optional[str] = None,
    connected_only: bool = False,
) -> list[dict]:
    with get_db() as db:
        query = "SELECT * FROM device_snapshots WHERE 1=1"
        params: list = []
        if trust_status:
            query += " AND trust_status = ?"
            params.append(trust_status)
        if connected_only:
            query += " AND is_connected = 1"
        query += " ORDER BY last_seen DESC"
        rows = db.execute(query, params).fetchall()
        return [dict(r) for r in rows]


def resolve_alert(alert_id: int, resolved_by: str):
    with get_db() as db:
        db.execute(
            "UPDATE threat_alerts SET is_resolved=1, resolved_by=?, "
            "resolved_at=? WHERE id=?",
            (resolved_by, datetime.now(timezone.utc).isoformat(), alert_id),
        )


def get_audit_entries(limit: int = 100, offset: int = 0) -> list[dict]:
    path = settings.AUDIT_LOG_PATH
    if not path.exists():
        return []
    entries = []
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    entries.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    entries.reverse()
    return entries[offset: offset + limit]


def count_audit_entries() -> int:
    path = settings.AUDIT_LOG_PATH
    if not path.exists():
        return 0
    count = 0
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                count += 1
    return count
