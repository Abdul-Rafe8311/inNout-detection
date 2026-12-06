import { useCallback, useEffect, useState } from "react";
import { auditRecords, type AuditScope } from "../api";
import { clock, TIER_BADGE } from "../lib/tier";
import type { AuditRecord, Tier } from "../types/telemetry";

const PILLS: { id: AuditScope; label: string }[] = [
  { id: "all", label: "All" },
  { id: "vault", label: "Vault & Exports" },
  { id: "scans", label: "Scans" },
];

const ACTION_LABEL: Record<string, string> = {
  SCAN: "Scan",
  QUARANTINE: "Quarantine",
  EXPORT: "Export",
  DELETE_ORIGINAL: "Delete original",
};

/** Read-only, collapsible view of the newest audit-log records. It never changes the chain. */
export default function AuditTrail({ version }: { version: string }) {
  const [open, setOpen] = useState(false);
  const [scope, setScope] = useState<AuditScope>("all");
  const [rows, setRows] = useState<AuditRecord[]>([]);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setRows(await auditRecords(scope));
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not load the audit trail");
    }
  }, [scope]);

  // Reload when opened, when the filter changes, and when the chain grows or is edited.
  useEffect(() => {
    if (open) void load();
  }, [open, load, version]);

  return (
    <details className="mt-3 rounded border border-line bg-bg p-2" onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary className="cursor-pointer text-xs font-medium text-slate-300">
        Audit trail records <span className="font-normal text-slate-500">(read-only, newest first)</span>
      </summary>
      <div className="mt-2 flex flex-wrap gap-1.5" role="group" aria-label="Filter audit records">
        {PILLS.map((p) => (
          <button key={p.id} type="button" onClick={() => setScope(p.id)} aria-pressed={scope === p.id}
            className={`rounded-full border px-2.5 py-0.5 text-[11px] ${scope === p.id ? "border-live bg-live/15 text-live" : "border-line text-slate-400 hover:text-slate-200"}`}>
            {p.label}
          </button>
        ))}
      </div>
      {error && <p className="mt-2 text-xs text-critical" role="alert">{error}</p>}
      <div className="mt-2 max-h-64 overflow-auto">
        <table className="w-full min-w-[34rem] text-left text-xs">
          <thead className="sticky top-0 bg-bg text-[10px] uppercase tracking-wider text-slate-500">
            <tr>
              <th className="py-1 pr-2 font-medium">#</th>
              <th className="py-1 pr-2 font-medium">Action</th>
              <th className="py-1 pr-2 font-medium">File / target</th>
              <th className="py-1 pr-2 font-medium">Time</th>
              <th className="py-1 font-medium">Chain hash</th>
            </tr>
          </thead>
          <tbody>
            {rows.length === 0 && !error && (
              <tr><td colSpan={5} className="py-2 text-slate-600">No records for this filter.</td></tr>
            )}
            {rows.map((r) => (
              <tr key={r.seq} className="border-t border-line/60 align-top">
                <td className="py-1 pr-2 font-mono text-slate-400">{r.seq}</td>
                <td className="py-1 pr-2 text-slate-200">
                  {ACTION_LABEL[r.action] ?? r.action}
                  {r.tier && (
                    <span className={`ml-1.5 rounded border px-1 py-px text-[10px] ${TIER_BADGE[r.tier as Tier] ?? "border-line text-slate-400"}`}>{r.tier}</span>
                  )}
                </td>
                <td className="max-w-[16rem] py-1 pr-2 text-slate-300">
                  <span className="block truncate" title={r.filename}>{r.filename}</span>
                  {r.target && <span className="block break-all font-mono text-[10px] text-slate-500">→ {r.target}</span>}
                </td>
                <td className="whitespace-nowrap py-1 pr-2 font-mono text-slate-500">{clock(r.timestamp)}</td>
                <td className="py-1 font-mono text-slate-500" title={r.chain_hash}>{r.chain_hash.slice(0, 12)}…</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </details>
  );
}
