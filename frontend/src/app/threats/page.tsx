"use client";

import { useEffect, useState } from "react";
import Badge from "@/components/Badge";
import StatCard from "@/components/StatCard";
import { api } from "@/lib/api";
import { ThreatAlert } from "@/lib/types";
import { wsClient } from "@/lib/websocket";

interface ThreatSummary {
  total_alerts: number;
  unresolved: number;
  by_severity: Record<string, number>;
  by_type: Record<string, number>;
  recent: ThreatAlert[];
}

export default function ThreatsPage() {
  const [summary, setSummary] = useState<ThreatSummary | null>(null);
  const [alerts, setAlerts] = useState<ThreatAlert[]>([]);
  const [filter, setFilter] = useState<string>("all");
  const [loading, setLoading] = useState(true);

  async function load() {
    try {
      const [s, a] = await Promise.all([
        api.get<ThreatSummary>("/api/threats/summary"),
        api.get<ThreatAlert[]>("/api/threats/alerts?limit=50"),
      ]);
      setSummary(s);
      setAlerts(a);
    } catch { /* redirect */ } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    load();
    const unsub = wsClient.subscribe((msg) => {
      if (msg.type === "threat_alert") load();
    });
    return unsub;
  }, []);

  async function resolveAlert(id: number) {
    try {
      await api.put(`/api/threats/alerts/${id}/resolve`, { resolution_notes: "Resolved from dashboard" });
      load();
    } catch { /* ignore */ }
  }

  const filtered = alerts.filter((a) => {
    if (filter === "unresolved") return !a.resolved;
    if (filter === "critical") return a.severity === "critical";
    if (filter === "high") return a.severity === "high";
    return true;
  });

  if (loading) {
    return <div className="flex items-center justify-center h-64 text-gray-500">Loading...</div>;
  }

  return (
    <div className="space-y-6">
      <h2 className="text-2xl font-bold text-gray-100">Threat Detection Centre</h2>

      {summary && (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          <StatCard label="Total Alerts" value={summary.total_alerts} color="gray" />
          <StatCard label="Unresolved" value={summary.unresolved} color="red" />
          <StatCard label="Critical" value={summary.by_severity.critical || 0} color="red" />
          <StatCard label="High" value={summary.by_severity.high || 0} color="yellow" />
        </div>
      )}

      <div className="flex gap-2 mb-4">
        {["all", "unresolved", "critical", "high"].map((f) => (
          <button
            key={f}
            onClick={() => setFilter(f)}
            className={`px-3 py-1 rounded text-xs font-medium transition-colors ${
              filter === f
                ? "bg-cyan-500/20 text-cyan-400 border border-cyan-500/30"
                : "bg-gray-800 text-gray-400 border border-gray-700 hover:bg-gray-700"
            }`}
          >
            {f.charAt(0).toUpperCase() + f.slice(1)}
          </button>
        ))}
      </div>

      <div className="bg-gray-900 border border-gray-800 rounded-lg divide-y divide-gray-800">
        {filtered.length === 0 && (
          <div className="p-8 text-center text-gray-600">No alerts match the current filter</div>
        )}
        {filtered.map((alert) => (
          <div key={alert.id} className="p-4 hover:bg-gray-800/30 transition-colors">
            <div className="flex items-start justify-between">
              <div className="flex-1">
                <div className="flex items-center gap-2 mb-1">
                  <Badge
                    label={alert.severity}
                    variant={alert.severity === "critical" ? "danger" : alert.severity === "high" ? "warning" : "info"}
                  />
                  <Badge label={alert.alert_type} variant="neutral" />
                  {alert.resolved && <Badge label="Resolved" variant="success" />}
                </div>
                <p className="text-sm text-gray-300 mb-1">{alert.description}</p>
                <div className="flex items-center gap-4 text-xs text-gray-500">
                  <span>Device: {alert.vendor_id}:{alert.product_id}</span>
                  <span>{new Date(alert.created_at).toLocaleString()}</span>
                  {alert.resolved_by && <span>Resolved by: {alert.resolved_by}</span>}
                </div>
              </div>
              {!alert.resolved && (
                <button
                  onClick={() => resolveAlert(alert.id)}
                  className="px-3 py-1 rounded text-xs bg-green-500/10 text-green-400 border border-green-500/20 hover:bg-green-500/20 transition-colors"
                >
                  Resolve
                </button>
              )}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
