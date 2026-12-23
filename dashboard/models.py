from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field


class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=50)
    email: Optional[str] = None
    password: str = Field(min_length=8, max_length=128)
    role: str = Field(default="viewer", pattern="^(admin|analyst|viewer)$")


class UserLogin(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    role: str
    username: str


class UserResponse(BaseModel):
    id: int
    username: str
    email: Optional[str] = None
    role: str
    is_active: bool
    created_at: Optional[str] = None
    last_login: Optional[str] = None


class DeviceResponse(BaseModel):
    id: int
    vendor_id: str
    product_id: str
    serial: Optional[str]
    port_path: Optional[str]
    device_name: Optional[str]
    manufacturer: Optional[str]
    interface_classes: list[str] = []
    trust_status: str
    risk_score: Optional[int]
    last_seen: str
    first_seen: str
    is_connected: bool


class DeviceEventResponse(BaseModel):
    id: int
    event_type: str
    vendor_id: Optional[str]
    product_id: Optional[str]
    serial: Optional[str]
    port_path: Optional[str]
    device_name: Optional[str]
    risk_score: Optional[int]
    risk_status: Optional[str]
    verdict: Optional[str]
    evidence: list[str] = []
    timestamp: str


class ThreatAlertResponse(BaseModel):
    id: int
    alert_type: str
    severity: str
    device_vendor_id: Optional[str]
    device_product_id: Optional[str]
    device_name: Optional[str]
    description: str
    evidence: list[str] = []
    risk_score: Optional[int]
    detection_sources: list[str] = []
    recommended_action: Optional[str]
    is_resolved: bool
    resolved_by: Optional[str]
    resolved_at: Optional[str]
    timestamp: str


class AlertResolve(BaseModel):
    resolution_notes: str = ""


class OverviewStats(BaseModel):
    total_devices: int
    connected_devices: int
    trusted_devices: int
    blocked_devices: int
    pending_approval: int
    unresolved_alerts: int
    events_24h: int
    threat_level: str = "LOW"
    system_health: str = "OPERATIONAL"


class AuditEntry(BaseModel):
    seq: Optional[int]
    action: str
    vendor_id: Optional[str]
    product_id: Optional[str]
    serial: Optional[str]
    port_path: Optional[str]
    risk_score: Optional[int]
    timestamp: Optional[str]
    verified: Optional[bool] = None


class AnalyticsReport(BaseModel):
    period: str
    total_events: int
    total_alerts: int
    devices_seen: int
    trust_distribution: dict
    risk_distribution: dict
    alert_types: dict
    detection_performance: dict


class PaginatedResponse(BaseModel):
    items: list
    total: int
    limit: int
    offset: int


class WebSocketMessage(BaseModel):
    type: str
    data: dict
    timestamp: str = Field(
        default_factory=lambda: datetime.now().isoformat())
