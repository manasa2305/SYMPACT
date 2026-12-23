import asyncio
import json
import logging
from datetime import datetime, timezone
from typing import Optional

from fastapi import WebSocket, WebSocketDisconnect

from dashboard.config import settings

logger = logging.getLogger("sympact.ws")


class ConnectionManager:
    def __init__(self):
        self.active: dict[str, WebSocket] = {}
        self._lock = asyncio.Lock()

    async def connect(self, websocket: WebSocket, client_id: str) -> bool:
        if len(self.active) >= settings.MAX_WS_CONNECTIONS:
            await websocket.close(code=1013, reason="Too many connections")
            return False
        await websocket.accept()
        async with self._lock:
            self.active[client_id] = websocket
        logger.info("WebSocket connected: %s (%d active)",
                     client_id, len(self.active))
        return True

    async def disconnect(self, client_id: str):
        async with self._lock:
            self.active.pop(client_id, None)
        logger.info("WebSocket disconnected: %s (%d active)",
                     client_id, len(self.active))

    async def broadcast(self, message: dict):
        payload = json.dumps(message)
        async with self._lock:
            stale = []
            for client_id, ws in self.active.items():
                try:
                    await ws.send_text(payload)
                except Exception:
                    stale.append(client_id)
            for client_id in stale:
                self.active.pop(client_id, None)

    async def send_to(self, client_id: str, message: dict):
        ws = self.active.get(client_id)
        if ws:
            try:
                await ws.send_text(json.dumps(message))
            except Exception:
                await self.disconnect(client_id)

    @property
    def connection_count(self) -> int:
        return len(self.active)


manager = ConnectionManager()


def make_event(event_type: str, data: dict) -> dict:
    return {
        "type": event_type,
        "data": data,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


async def broadcast_device_event(event_type: str, device: dict,
                                  assessment: Optional[dict] = None):
    data = {
        "vendor_id": device.get("vendor_id"),
        "product_id": device.get("product_id"),
        "serial": device.get("serial"),
        "port_path": device.get("port_path"),
        "product": device.get("product"),
        "manufacturer": device.get("manufacturer"),
    }
    if assessment:
        data["risk_score"] = assessment.get("risk", {}).get("score")
        data["risk_status"] = assessment.get("risk", {}).get("status")
        data["verdict"] = assessment.get("verdict")
        data["identity_status"] = assessment.get("identity_check", {}).get("status")
        data["crypto_status"] = assessment.get("crypto_auth", {}).get("status")
    await manager.broadcast(make_event(event_type, data))


async def broadcast_threat_alert(alert: dict):
    await manager.broadcast(make_event("threat_alert", alert))


async def broadcast_trust_change(device_id: str, new_status: str, changed_by: str):
    await manager.broadcast(make_event("trust_change", {
        "device_id": device_id,
        "new_status": new_status,
        "changed_by": changed_by,
    }))


async def broadcast_enforcement_event(action: str, device: dict):
    await manager.broadcast(make_event("enforcement", {
        "action": action,
        "vendor_id": device.get("vendor_id"),
        "product_id": device.get("product_id"),
    }))
