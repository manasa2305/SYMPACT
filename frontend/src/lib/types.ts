export interface OverviewStats {
  total_devices: number;
  connected_devices: number;
  trusted_devices: number;
  pending_devices: number;
  blocked_devices: number;
  total_events_24h: number;
  active_alerts: number;
  high_risk_events_24h: number;
}

export interface DeviceEvent {
  id: number;
  vendor_id: string;
  product_id: string;
  product_name: string | null;
  serial: string | null;
  event_type: string;
  risk_score: number | null;
  risk_status: string | null;
  verdict: string | null;
  evidence: string[];
  timestamp: string;
}

export interface DeviceSnapshot {
  id: number;
  vendor_id: string;
  product_id: string;
  product_name: string | null;
  manufacturer: string | null;
  serial: string | null;
  fingerprint: string | null;
  interface_classes: number[];
  trust_status: string;
  risk_score: number | null;
  risk_status: string | null;
  is_connected: boolean;
  first_seen: string;
  last_seen: string;
}

export interface ThreatAlert {
  id: number;
  alert_type: string;
  severity: string;
  vendor_id: string;
  product_id: string;
  device_name: string | null;
  description: string;
  evidence: string[];
  resolved: boolean;
  resolved_by: string | null;
  resolution_notes: string | null;
  created_at: string;
}

export interface AuditEntry {
  action: string;
  vendor_id?: string;
  product_id?: string;
  serial?: string;
  timestamp?: string;
  hmac?: string;
  prev_hash?: string;
  [key: string]: unknown;
}

export interface AnalyticsReport {
  report_period_days: number;
  generated_at: string;
  summary: {
    total_events: number;
    total_alerts: number;
    unresolved_alerts: number;
    unique_devices: number;
    high_risk_events: number;
  };
  top_risky_devices: Array<{
    vendor_id: string;
    product_id: string;
    product_name: string | null;
    events: number;
    max_risk: number;
  }>;
  synthetic_data_notice: string;
}

export interface WebSocketMessage {
  type: "device_event" | "threat_alert" | "trust_change" | "enforcement";
  data: Record<string, unknown>;
  timestamp: string;
}
