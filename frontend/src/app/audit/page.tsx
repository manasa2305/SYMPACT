"use client";

import { useEffect, useState } from "react";
import Badge from "@/components/Badge";
import StatCard from "@/components/StatCard";
import { api } from "@/lib/api";

interface AuditLog {
  total: number;
  offset: number;
  limit: number;
  entries: Array<Record<string, unknown>>;
}

interface AuditStats {
  total_entries: number;
  by_event_type: Record<string, number>;
}

interface VerifyResult {
  valid: boolean;
  total: number;
  verified: number;
  errors?: Array<Record<string, unknown>>;
  message?: string;
  error?: string;
}

export default function AuditPage() {
  const [logs, setLogs] = useState<AuditLog | null>(null);
  const [stats, setStats] = useState<AuditStats | null>(null);
  const [verifyResult, setVerifyResult] = useState<VerifyResult | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [page, setPage] = useState(0);
  const [loading, setLoading] = useState(true);
  const pageSize = 50;

  async function loadLogs(offset: number) {
    try {
      const data = await api.get<AuditLog>(`/api/audit/logs?limit=${pageSize}&offset=${offset}`);
      setLogs(data);
    } catch { /* redirect */ }
  }

  useEffect(() => {
    async function load() {
      try {
        const [l, s] = await Promise.all([
          api.get<AuditLog>(`/api/audit/logs?limit=${pageSize}&offset=0`),
          api.get<AuditStats>("/api/audit/stats"),
        ]);
        setLogs(l);
        setStats(s);
      } catch { /* redirect */ } finally {
        setLoading(false);
      }
    }
    load();
  }, []);

  async function verify() {
    setVerifying(true);
    try {
      const result = await api.get<VerifyResult>("/api/audit/verify");
      setVerifyResult(result);
    } catch { /* ignore */ } finally {
      setVerifying(false);
    }
  }

  function nextPage() {
    const newPage = page + 1;
    setPage(newPage);
    loadLogs(newPage * pageSize);
  }

  function prevPage() {
    if (page <= 0) return;
    const newPage = page - 1;
    setPage(newPage);
    loadLogs(newPage * pageSize);
  }

  if (loading) {
    return <div className="flex items-center justify-center h-64 text-gray-500">Loading...</div>;
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h2 className="text-2xl font-bold text-gray-100">Audit Logs</h2>
        <button
          onClick={verify}
          disabled={verifying}
          className="px-4 py-2 rounded text-sm bg-cyan-500/10 text-cyan-400 border border-cyan-500/20 hover:bg-cyan-500/20 transition-colors disabled:opacity-50"
        >
          {verifying ? "Verifying..." : "Verify Chain Integrity"}
        </button>
      </div>

      {verifyResult && (
        <div className={`p-4 rounded-lg border ${verifyResult.valid ? "bg-green-500/5 border-green-500/20" : "bg-red-500/5 border-red-500/20"}`}>
          <div className="flex items-center gap-2 mb-1">
            <Badge label={verifyResult.valid ? "VALID" : "TAMPERED"} variant={verifyResult.valid ? "success" : "danger"} />
            <span className="text-sm text-gray-300">
              {verifyResult.verified} of {verifyResult.total} entries verified
            </span>
          </div>
          {verifyResult.message && <p className="text-xs text-gray-500">{verifyResult.message}</p>}
          {verifyResult.error && <p className="text-xs text-red-400">{verifyResult.error}</p>}
          {verifyResult.errors && verifyResult.errors.length > 0 && (
            <div className="mt-2 text-xs text-red-400">
              {verifyResult.errors.map((e, i) => (
                <p key={i}>Entry {String(e.index)}: {String(e.error)}</p>
              ))}
            </div>
          )}
        </div>
      )}

      {stats && (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          <StatCard label="Total Entries" value={stats.total_entries} color="cyan" />
          {Object.entries(stats.by_event_type).slice(0, 3).map(([type, count]) => (
            <StatCard key={type} label={type} value={count} color="gray" />
          ))}
        </div>
      )}

      <div className="bg-gray-900 border border-gray-800 rounded-lg">
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-gray-800">
                <th className="text-left px-3 py-2 text-xs uppercase tracking-wider text-gray-500">Action</th>
                <th className="text-left px-3 py-2 text-xs uppercase tracking-wider text-gray-500">Device</th>
                <th className="text-left px-3 py-2 text-xs uppercase tracking-wider text-gray-500">Details</th>
                <th className="text-left px-3 py-2 text-xs uppercase tracking-wider text-gray-500">Chain</th>
              </tr>
            </thead>
            <tbody>
              {(!logs || logs.entries.length === 0) && (
                <tr>
                  <td colSpan={4} className="text-center py-8 text-gray-600">No audit entries</td>
                </tr>
              )}
              {logs?.entries.map((entry, i) => (
                <tr key={i} className="border-b border-gray-800/50 hover:bg-gray-800/30">
                  <td className="px-3 py-2">
                    <Badge label={String(entry.action || entry.event_id || "unknown")} variant="info" />
                  </td>
                  <td className="px-3 py-2 font-mono text-xs text-gray-400">
                    {entry.vendor_id ? `${entry.vendor_id}:${entry.product_id}` : "-"}
                  </td>
                  <td className="px-3 py-2 text-xs text-gray-500 max-w-xs truncate">
                    {entry.serial ? `SN: ${entry.serial}` : ""}
                    {entry.user ? ` User: ${entry.user}` : ""}
                    {entry.risk_score !== undefined ? ` Risk: ${entry.risk_score}` : ""}
                  </td>
                  <td className="px-3 py-2">
                    {entry.hmac ? (
                      <span className="text-xs font-mono text-green-500/70" title={String(entry.hmac)}>
                        HMAC
                      </span>
                    ) : (
                      <span className="text-xs text-gray-700">-</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="flex items-center justify-between p-3 border-t border-gray-800">
          <button
            onClick={prevPage}
            disabled={page === 0}
            className="px-3 py-1 rounded text-xs bg-gray-800 text-gray-400 disabled:opacity-30 hover:bg-gray-700"
          >
            Previous
          </button>
          <span className="text-xs text-gray-500">Page {page + 1}</span>
          <button
            onClick={nextPage}
            disabled={!logs || logs.entries.length < pageSize}
            className="px-3 py-1 rounded text-xs bg-gray-800 text-gray-400 disabled:opacity-30 hover:bg-gray-700"
          >
            Next
          </button>
        </div>
      </div>
    </div>
  );
}
