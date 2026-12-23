"use client";

import { useEffect, useState } from "react";
import Badge, { riskBadgeVariant, trustBadgeVariant } from "@/components/Badge";
import DataTable from "@/components/DataTable";
import { api } from "@/lib/api";
import { DeviceSnapshot, DeviceEvent } from "@/lib/types";
import { wsClient } from "@/lib/websocket";

export default function DevicesPage() {
  const [devices, setDevices] = useState<DeviceSnapshot[]>([]);
  const [selected, setSelected] = useState<DeviceSnapshot | null>(null);
  const [events, setEvents] = useState<DeviceEvent[]>([]);
  const [filter, setFilter] = useState<string>("all");
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    async function load() {
      try {
        const data = await api.get<DeviceSnapshot[]>("/api/devices/");
        setDevices(data);
      } catch { /* redirect */ } finally {
        setLoading(false);
      }
    }
    load();

    const unsub = wsClient.subscribe((msg) => {
      if (msg.type === "device_event") {
        load();
      }
    });
    return unsub;
  }, []);

  useEffect(() => {
    if (!selected) return;
    api.get<DeviceEvent[]>(`/api/devices/${selected.id}/events`).then(setEvents).catch(() => {});
  }, [selected]);

  const filtered = devices.filter((d) => {
    if (filter === "connected") return d.is_connected;
    if (filter === "trusted") return d.trust_status === "trusted";
    if (filter === "pending") return d.trust_status === "pending";
    if (filter === "blocked") return d.trust_status === "revoked" || d.trust_status === "blocked";
    return true;
  });

  if (loading) {
    return <div className="flex items-center justify-center h-64 text-gray-500">Loading...</div>;
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h2 className="text-2xl font-bold text-gray-100">Live Device Monitoring</h2>
        <div className="flex gap-2">
          {["all", "connected", "trusted", "pending", "blocked"].map((f) => (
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
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 bg-gray-900 border border-gray-800 rounded-lg p-4">
          <DataTable<DeviceSnapshot>
            columns={[
              { key: "vendor_id", label: "VID:PID", render: (d) => (
                <button
                  onClick={() => setSelected(d)}
                  className="font-mono text-cyan-400 hover:underline"
                >
                  {d.vendor_id}:{d.product_id}
                </button>
              )},
              { key: "product_name", label: "Name", render: (d) => d.product_name || "Unknown" },
              { key: "trust_status", label: "Trust", render: (d) => (
                <Badge label={d.trust_status} variant={trustBadgeVariant(d.trust_status)} />
              )},
              { key: "risk_status", label: "Risk", render: (d) => (
                d.risk_status
                  ? <Badge label={d.risk_status} variant={riskBadgeVariant(d.risk_status)} />
                  : <span className="text-gray-600">-</span>
              )},
              { key: "is_connected", label: "Status", render: (d) => (
                <span className={`flex items-center gap-1 text-xs ${d.is_connected ? "text-green-400" : "text-gray-600"}`}>
                  <span className={`w-2 h-2 rounded-full ${d.is_connected ? "bg-green-400" : "bg-gray-700"}`} />
                  {d.is_connected ? "Connected" : "Disconnected"}
                </span>
              )},
              { key: "last_seen", label: "Last Seen", render: (d) => (
                <span className="text-xs text-gray-500">{new Date(d.last_seen).toLocaleString()}</span>
              )},
            ]}
            data={filtered}
            emptyMessage="No devices found"
          />
        </div>

        <div className="bg-gray-900 border border-gray-800 rounded-lg p-4">
          <h3 className="text-sm font-semibold text-gray-400 uppercase tracking-wider mb-3">
            Device Details
          </h3>
          {!selected ? (
            <p className="text-gray-600 text-sm">Select a device to view details</p>
          ) : (
            <div className="space-y-3 text-sm">
              <div>
                <span className="text-gray-500">VID:PID</span>
                <p className="font-mono text-cyan-400">{selected.vendor_id}:{selected.product_id}</p>
              </div>
              <div>
                <span className="text-gray-500">Name</span>
                <p>{selected.product_name || "Unknown"}</p>
              </div>
              <div>
                <span className="text-gray-500">Manufacturer</span>
                <p>{selected.manufacturer || "Unknown"}</p>
              </div>
              <div>
                <span className="text-gray-500">Serial</span>
                <p className="font-mono text-xs">{selected.serial || "N/A"}</p>
              </div>
              <div>
                <span className="text-gray-500">Fingerprint</span>
                <p className="font-mono text-xs break-all">{selected.fingerprint || "N/A"}</p>
              </div>
              <div>
                <span className="text-gray-500">Interface Classes</span>
                <p className="font-mono text-xs">{(selected.interface_classes || []).join(", ") || "N/A"}</p>
              </div>
              <div>
                <span className="text-gray-500">Trust</span>
                <Badge label={selected.trust_status} variant={trustBadgeVariant(selected.trust_status)} />
              </div>
              <div>
                <span className="text-gray-500">First Seen</span>
                <p className="text-xs">{new Date(selected.first_seen).toLocaleString()}</p>
              </div>

              <h4 className="text-xs font-semibold text-gray-500 uppercase tracking-wider pt-2 border-t border-gray-800">
                Recent Events
              </h4>
              {events.length === 0 && <p className="text-gray-600 text-xs">No events</p>}
              {events.slice(0, 5).map((e, i) => (
                <div key={i} className="text-xs py-1 border-b border-gray-800/50">
                  <span className="text-gray-400">{e.event_type}</span>
                  {e.risk_status && (
                    <Badge label={e.risk_status} variant={riskBadgeVariant(e.risk_status)} />
                  )}
                  <span className="text-gray-600 ml-1">{new Date(e.timestamp).toLocaleTimeString()}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
