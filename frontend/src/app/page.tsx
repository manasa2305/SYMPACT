"use client";

import { useEffect, useState } from "react";
import StatCard from "@/components/StatCard";
import Badge, { riskBadgeVariant } from "@/components/Badge";
import { api } from "@/lib/api";
import { OverviewStats, DeviceEvent, ThreatAlert } from "@/lib/types";
import { wsClient } from "@/lib/websocket";

export default function OverviewPage() {
  const [stats, setStats] = useState<OverviewStats | null>(null);
  const [events, setEvents] = useState<DeviceEvent[]>([]);
  const [alerts, setAlerts] = useState<ThreatAlert[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    async function load() {
      try {
        const [s, e, a] = await Promise.all([
          api.get<OverviewStats>("/api/overview/stats"),
          api.get<DeviceEvent[]>("/api/overview/recent-events?limit=10"),
          api.get<ThreatAlert[]>("/api/overview/recent-alerts?limit=5"),
        ]);
        setStats(s);
        setEvents(e);
        setAlerts(a);
      } catch {
        /* handled by api client redirect */
      } finally {
        setLoading(false);
      }
    }
    load();

    const unsub = wsClient.subscribe((msg) => {
      if (msg.type === "device_event") {
        setEvents((prev) => [msg.data as unknown as DeviceEvent, ...prev.slice(0, 9)]);
      }
      if (msg.type === "threat_alert") {
        setAlerts((prev) => [msg.data as unknown as ThreatAlert, ...prev.slice(0, 4)]);
      }
    });
    return unsub;
  }, []);

  if (loading) {
    return <div className="flex items-center justify-center h-64 text-gray-500">Loading...</div>;
  }

  return (
    <div className="space-y-6">
      <h2 className="text-2xl font-bold text-gray-100">Security Overview</h2>

      {stats && (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          <StatCard label="Total Devices" value={stats.total_devices} color="cyan" />
          <StatCard label="Connected" value={stats.connected_devices} color="green" />
          <StatCard label="Active Alerts" value={stats.active_alerts} color="red" />
          <StatCard label="High Risk (24h)" value={stats.high_risk_events_24h} color="yellow" />
          <StatCard label="Trusted" value={stats.trusted_devices} color="green" />
          <StatCard label="Pending" value={stats.pending_devices} color="yellow" />
          <StatCard label="Blocked" value={stats.blocked_devices} color="red" />
          <StatCard label="Events (24h)" value={stats.total_events_24h} color="gray" />
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-gray-900 border border-gray-800 rounded-lg p-4">
          <h3 className="text-sm font-semibold text-gray-400 uppercase tracking-wider mb-3">
            Recent Device Events
          </h3>
          <div className="space-y-2">
            {events.length === 0 && <p className="text-gray-600 text-sm">No recent events</p>}
            {events.map((e, i) => (
              <div key={i} className="flex items-center justify-between py-2 border-b border-gray-800/50 last:border-0">
                <div>
                  <span className="text-sm font-mono text-gray-300">
                    {e.vendor_id}:{e.product_id}
                  </span>
                  <span className="ml-2 text-xs text-gray-500">{e.product_name || "Unknown"}</span>
                </div>
                <div className="flex items-center gap-2">
                  {e.risk_status && (
                    <Badge label={e.risk_status} variant={riskBadgeVariant(e.risk_status)} />
                  )}
                  <span className="text-xs text-gray-600">
                    {new Date(e.timestamp).toLocaleTimeString()}
                  </span>
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="bg-gray-900 border border-gray-800 rounded-lg p-4">
          <h3 className="text-sm font-semibold text-gray-400 uppercase tracking-wider mb-3">
            Active Threat Alerts
          </h3>
          <div className="space-y-2">
            {alerts.length === 0 && <p className="text-gray-600 text-sm">No active alerts</p>}
            {alerts.map((a, i) => (
              <div key={i} className="py-2 border-b border-gray-800/50 last:border-0">
                <div className="flex items-center justify-between">
                  <span className="text-sm text-gray-300">{a.description}</span>
                  <Badge
                    label={a.severity}
                    variant={a.severity === "critical" ? "danger" : a.severity === "high" ? "warning" : "info"}
                  />
                </div>
                <span className="text-xs text-gray-600">
                  {new Date(a.created_at).toLocaleString()}
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
