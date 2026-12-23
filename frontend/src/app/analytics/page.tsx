"use client";

import { useEffect, useState } from "react";
import StatCard from "@/components/StatCard";
import { api } from "@/lib/api";
import { AnalyticsReport } from "@/lib/types";

interface RiskTrends {
  period_days: number;
  daily_risk: Array<{ day: string; avg_score: number; max_score: number; events: number }>;
  by_risk_status: Record<string, number>;
}

interface DeviceActivity {
  period_days: number;
  daily_events: Array<{ day: string; count: number }>;
  by_event_type: Record<string, number>;
}

export default function AnalyticsPage() {
  const [report, setReport] = useState<AnalyticsReport | null>(null);
  const [riskTrends, setRiskTrends] = useState<RiskTrends | null>(null);
  const [activity, setActivity] = useState<DeviceActivity | null>(null);
  const [days, setDays] = useState(30);
  const [loading, setLoading] = useState(true);

  async function load(period: number) {
    try {
      const [r, rt, a] = await Promise.all([
        api.get<AnalyticsReport>(`/api/analytics/report?days=${period}`),
        api.get<RiskTrends>(`/api/analytics/risk-trends?days=${period}`),
        api.get<DeviceActivity>(`/api/analytics/device-activity?days=${period}`),
      ]);
      setReport(r);
      setRiskTrends(rt);
      setActivity(a);
    } catch { /* redirect */ } finally {
      setLoading(false);
    }
  }

  useEffect(() => { load(days); }, [days]);

  if (loading) {
    return <div className="flex items-center justify-center h-64 text-gray-500">Loading...</div>;
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h2 className="text-2xl font-bold text-gray-100">Analytics & Reports</h2>
        <div className="flex gap-2">
          {[7, 30, 60, 90].map((d) => (
            <button
              key={d}
              onClick={() => { setDays(d); setLoading(true); }}
              className={`px-3 py-1 rounded text-xs font-medium transition-colors ${
                days === d
                  ? "bg-cyan-500/20 text-cyan-400 border border-cyan-500/30"
                  : "bg-gray-800 text-gray-400 border border-gray-700 hover:bg-gray-700"
              }`}
            >
              {d}d
            </button>
          ))}
        </div>
      </div>

      {report && (
        <>
          <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
            <StatCard label="Total Events" value={report.summary.total_events} color="cyan" />
            <StatCard label="Unique Devices" value={report.summary.unique_devices} color="green" />
            <StatCard label="Total Alerts" value={report.summary.total_alerts} color="yellow" />
            <StatCard label="Unresolved" value={report.summary.unresolved_alerts} color="red" />
            <StatCard label="High Risk" value={report.summary.high_risk_events} color="red" />
          </div>

          <div className="bg-yellow-500/5 border border-yellow-500/20 rounded-lg p-3 text-xs text-yellow-400">
            {report.synthetic_data_notice}
          </div>
        </>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {activity && (
          <div className="bg-gray-900 border border-gray-800 rounded-lg p-4">
            <h3 className="text-sm font-semibold text-gray-400 uppercase tracking-wider mb-3">
              Device Activity
            </h3>
            <div className="space-y-2">
              {Object.entries(activity.by_event_type).map(([type, count]) => (
                <div key={type} className="flex items-center justify-between py-1">
                  <span className="text-sm text-gray-400">{type}</span>
                  <div className="flex items-center gap-2">
                    <div className="w-32 bg-gray-800 rounded-full h-2">
                      <div
                        className="bg-cyan-500 h-2 rounded-full"
                        style={{ width: `${Math.min(100, (count / Math.max(...Object.values(activity.by_event_type))) * 100)}%` }}
                      />
                    </div>
                    <span className="text-xs font-mono text-gray-500 w-10 text-right">{count}</span>
                  </div>
                </div>
              ))}
            </div>
            {activity.daily_events.length > 0 && (
              <div className="mt-4 pt-3 border-t border-gray-800">
                <h4 className="text-xs text-gray-500 mb-2">Daily Event Count</h4>
                <div className="flex items-end gap-1 h-20">
                  {activity.daily_events.slice(-30).map((d, i) => {
                    const max = Math.max(...activity.daily_events.map((x) => x.count), 1);
                    return (
                      <div
                        key={i}
                        className="flex-1 bg-cyan-500/30 rounded-t hover:bg-cyan-500/50 transition-colors"
                        style={{ height: `${(d.count / max) * 100}%`, minHeight: "2px" }}
                        title={`${d.day}: ${d.count} events`}
                      />
                    );
                  })}
                </div>
              </div>
            )}
          </div>
        )}

        {riskTrends && (
          <div className="bg-gray-900 border border-gray-800 rounded-lg p-4">
            <h3 className="text-sm font-semibold text-gray-400 uppercase tracking-wider mb-3">
              Risk Distribution
            </h3>
            <div className="space-y-3">
              {Object.entries(riskTrends.by_risk_status).map(([status, count]) => {
                const color = status === "HIGH_RISK" ? "bg-red-500" : status === "SUSPICIOUS" ? "bg-yellow-500" : "bg-green-500";
                const total = Object.values(riskTrends.by_risk_status).reduce((a, b) => a + b, 0);
                return (
                  <div key={status}>
                    <div className="flex justify-between text-sm mb-1">
                      <span className="text-gray-400">{status}</span>
                      <span className="text-gray-500">{count} ({total > 0 ? Math.round((count / total) * 100) : 0}%)</span>
                    </div>
                    <div className="w-full bg-gray-800 rounded-full h-2">
                      <div
                        className={`${color} h-2 rounded-full`}
                        style={{ width: `${total > 0 ? (count / total) * 100 : 0}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
            {riskTrends.daily_risk.length > 0 && (
              <div className="mt-4 pt-3 border-t border-gray-800">
                <h4 className="text-xs text-gray-500 mb-2">Daily Risk Score (Avg / Max)</h4>
                <div className="flex items-end gap-1 h-20">
                  {riskTrends.daily_risk.slice(-30).map((d, i) => {
                    return (
                      <div key={i} className="flex-1 flex flex-col items-center gap-0.5" title={`${d.day}: avg=${d.avg_score?.toFixed(1)}, max=${d.max_score}`}>
                        <div
                          className="w-full bg-red-500/40 rounded-t"
                          style={{ height: `${d.max_score}%`, minHeight: "1px" }}
                        />
                        <div
                          className="w-full bg-yellow-500/40 rounded-t"
                          style={{ height: `${d.avg_score}%`, minHeight: "1px" }}
                        />
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </div>
        )}
      </div>

      {report && report.top_risky_devices.length > 0 && (
        <div className="bg-gray-900 border border-gray-800 rounded-lg p-4">
          <h3 className="text-sm font-semibold text-gray-400 uppercase tracking-wider mb-3">
            Top Risky Devices
          </h3>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-gray-800">
                  <th className="text-left px-3 py-2 text-xs uppercase tracking-wider text-gray-500">VID:PID</th>
                  <th className="text-left px-3 py-2 text-xs uppercase tracking-wider text-gray-500">Name</th>
                  <th className="text-left px-3 py-2 text-xs uppercase tracking-wider text-gray-500">Events</th>
                  <th className="text-left px-3 py-2 text-xs uppercase tracking-wider text-gray-500">Max Risk</th>
                </tr>
              </thead>
              <tbody>
                {report.top_risky_devices.map((d, i) => (
                  <tr key={i} className="border-b border-gray-800/50 hover:bg-gray-800/30">
                    <td className="px-3 py-2 font-mono text-cyan-400">{d.vendor_id}:{d.product_id}</td>
                    <td className="px-3 py-2 text-gray-400">{d.product_name || "Unknown"}</td>
                    <td className="px-3 py-2 text-gray-400">{d.events}</td>
                    <td className="px-3 py-2">
                      <span className={`font-mono ${d.max_risk >= 60 ? "text-red-400" : d.max_risk >= 25 ? "text-yellow-400" : "text-green-400"}`}>
                        {d.max_risk}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
