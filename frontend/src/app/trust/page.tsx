"use client";

import { useEffect, useState } from "react";
import Badge, { trustBadgeVariant, riskBadgeVariant } from "@/components/Badge";
import StatCard from "@/components/StatCard";
import { api } from "@/lib/api";
import { DeviceSnapshot } from "@/lib/types";

interface TrustStats {
  total_devices: number;
  by_status: Record<string, number>;
  recent_decisions: Array<Record<string, unknown>>;
}

export default function TrustPage() {
  const [devices, setDevices] = useState<DeviceSnapshot[]>([]);
  const [stats, setStats] = useState<TrustStats | null>(null);
  const [loading, setLoading] = useState(true);

  async function load() {
    try {
      const [d, s] = await Promise.all([
        api.get<DeviceSnapshot[]>("/api/trust/registry"),
        api.get<TrustStats>("/api/trust/stats"),
      ]);
      setDevices(d);
      setStats(s);
    } catch { /* redirect */ } finally {
      setLoading(false);
    }
  }

  useEffect(() => { load(); }, []);

  async function decide(deviceId: number, action: "approve" | "revoke") {
    try {
      await api.post(`/api/trust/decide/${deviceId}`, { action, reason: `${action} from dashboard` });
      load();
    } catch { /* ignore */ }
  }

  if (loading) {
    return <div className="flex items-center justify-center h-64 text-gray-500">Loading...</div>;
  }

  return (
    <div className="space-y-6">
      <h2 className="text-2xl font-bold text-gray-100">Device Trust Management</h2>

      {stats && (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          <StatCard label="Total Devices" value={stats.total_devices} color="cyan" />
          <StatCard label="Trusted" value={stats.by_status.trusted || 0} color="green" />
          <StatCard label="Pending" value={stats.by_status.pending || 0} color="yellow" />
          <StatCard label="Revoked" value={(stats.by_status.revoked || 0) + (stats.by_status.blocked || 0)} color="red" />
        </div>
      )}

      <div className="bg-gray-900 border border-gray-800 rounded-lg divide-y divide-gray-800">
        {devices.length === 0 && (
          <div className="p-8 text-center text-gray-600">No devices in trust registry</div>
        )}
        {devices.map((device) => (
          <div key={device.id} className="p-4 hover:bg-gray-800/30 transition-colors">
            <div className="flex items-center justify-between">
              <div className="flex-1">
                <div className="flex items-center gap-3 mb-1">
                  <span className="font-mono text-cyan-400">{device.vendor_id}:{device.product_id}</span>
                  <Badge label={device.trust_status} variant={trustBadgeVariant(device.trust_status)} />
                  {device.risk_status && (
                    <Badge label={device.risk_status} variant={riskBadgeVariant(device.risk_status)} />
                  )}
                  <span className={`flex items-center gap-1 text-xs ${device.is_connected ? "text-green-400" : "text-gray-600"}`}>
                    <span className={`w-2 h-2 rounded-full ${device.is_connected ? "bg-green-400" : "bg-gray-700"}`} />
                    {device.is_connected ? "Connected" : "Offline"}
                  </span>
                </div>
                <div className="text-sm text-gray-400">
                  {device.product_name || "Unknown Device"}
                  {device.manufacturer && ` - ${device.manufacturer}`}
                </div>
                <div className="text-xs text-gray-600 mt-1">
                  Serial: {device.serial || "N/A"} | First seen: {new Date(device.first_seen).toLocaleDateString()}
                </div>
              </div>
              <div className="flex gap-2">
                {device.trust_status !== "trusted" && (
                  <button
                    onClick={() => decide(device.id, "approve")}
                    className="px-3 py-1.5 rounded text-xs bg-green-500/10 text-green-400 border border-green-500/20 hover:bg-green-500/20 transition-colors"
                  >
                    Approve
                  </button>
                )}
                {device.trust_status !== "revoked" && device.trust_status !== "blocked" && (
                  <button
                    onClick={() => decide(device.id, "revoke")}
                    className="px-3 py-1.5 rounded text-xs bg-red-500/10 text-red-400 border border-red-500/20 hover:bg-red-500/20 transition-colors"
                  >
                    Revoke
                  </button>
                )}
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
