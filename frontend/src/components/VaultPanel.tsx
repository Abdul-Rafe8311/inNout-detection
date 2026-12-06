import { useCallback, useEffect, useState } from "react";
import { quarantineExports, quarantineList, restoreQuarantined } from "../api";
import Hint from "./Hint";
import { NOTICE_CLASS, toNotice, type Notice } from "../lib/notice";
import type { ExportedCopy, QuarantineEntry } from "../types/telemetry";

export default function VaultPanel({ refreshKey }: { refreshKey: number }) {
  const [entries, setEntries] = useState<QuarantineEntry[]>([]);
  const [note, setNote] = useState<Notice | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [exports, setExports] = useState<Record<string, ExportedCopy[]>>({});
  const [copied, setCopied] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setEntries(await quarantineList());
      setError(null);
      // The exported copies come from the folder itself, so they survive a page reload.
      setExports((await quarantineExports()).exports);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not load the vault");
    }
  }, []);
  useEffect(() => { void load(); }, [load, refreshKey]);

  const exportCopy = async (e: QuarantineEntry) => {
    if (e.tier !== "SAFE") {
      const ok = window.confirm(
        `"${e.filename}" was flagged ${e.tier}.\n\nThis writes a decrypted copy to disk. ` +
          "It is saved with a .quarantined extension so it cannot be run by double-clicking, " +
          "but it is still potentially dangerous. Never open or run it outside an isolated VM.\n\n" +
          "Export it anyway? (The export is recorded in the audit log.)",
      );
      if (!ok) return;
    }
    setBusyId(e.id);
    try {
      const r = await restoreQuarantined(e.id);
      void load();
      setNote({ text: `Copy exported, SHA-256 re-checked ✓ → ${r.restored_path}. The vault entry is kept.`, tone: "info" });
    } catch (err) {
      setNote(toNotice(err, "Export failed"));
    } finally {
      setBusyId(null);
    }
  };

  const copyPath = async (path: string) => {
    try {
      await navigator.clipboard.writeText(path);
      setCopied(path);
      window.setTimeout(() => setCopied((c) => (c === path ? null : c)), 1500);
    } catch {
      setNote({ text: `Clipboard unavailable. Path: ${path}`, tone: "info" });
    }
  };

  return (
    <section className="rounded-lg border border-line bg-card p-4">
      <h2 className="text-sm font-medium text-slate-200">
        Quarantine vault (AES-256-GCM)
        <Hint text="Quarantine stores an encrypted copy; the original is never removed automatically. 'Export copy & verify' decrypts a copy to data/restored/ as *.quarantined, re-checks its SHA-256 and logs the export. Never run an exported file outside an isolated VM." />
      </h2>
      <p className="mt-1 text-xs text-slate-400">
        Flagged files are copied here encrypted. The original stays untouched unless you delete it.
        Exporting writes a verified plaintext <em>copy</em> to <code className="font-mono">data/restored/</code> as
        <code className="font-mono"> *.quarantined</code> and leaves the vault entry in place; every export is logged
        in the audit chain.
      </p>
      {error && <p className="mt-2 text-xs text-suspicious">{error}</p>}
      <ul className="mt-3 space-y-2">
        {entries.length === 0 && !error && <li className="text-sm text-slate-600">Nothing quarantined yet.</li>}
        {entries.map((e) => {
          const copies = exports[e.id] ?? [];
          return (
            <li key={e.id} className="rounded border border-line bg-bg px-3 py-2 text-sm">
              <div className="flex flex-wrap items-center gap-2">
                <span className="mr-auto min-w-0 truncate" title={e.original_path}>{e.filename}</span>
                {copies.length > 0 ? (
                  <span className="rounded border border-live/40 bg-live/10 px-1.5 py-0.5 text-[11px] text-live">
                    Exported · {copies.length} {copies.length === 1 ? "copy" : "copies"}
                  </span>
                ) : (
                  <span className="rounded border border-line px-1.5 py-0.5 text-[11px] text-slate-400">Quarantined</span>
                )}
                <code className="font-mono text-[11px] text-slate-500">{e.sha256.slice(0, 12)}</code>
                {e.original_deleted && <span className="text-xs text-suspicious">original deleted</span>}
                <button type="button" disabled={busyId === e.id} onClick={() => void exportCopy(e)}
                  title="Decrypt a copy to data/restored/ and verify its SHA-256. The vault entry is kept."
                  className="rounded border border-line px-2 py-0.5 text-xs text-live hover:bg-line/60 disabled:opacity-40">Export copy &amp; verify</button>
              </div>
              {copies.length > 0 && (
                <ul className="mt-2 space-y-1 border-t border-line/60 pt-2">
                  {copies.map((c) => (
                    <li key={c.path} className="flex flex-wrap items-center gap-2 text-xs">
                      <code className="min-w-0 flex-1 break-all font-mono text-slate-400" title={c.path}>{c.name}</code>
                      <span className="font-mono text-[10px] text-slate-600">{c.size_bytes} B</span>
                      <button type="button" onClick={() => void copyPath(c.path)}
                        className="rounded border border-line px-2 py-0.5 text-[11px] text-slate-300 hover:bg-line/60">
                        {copied === c.path ? "Copied ✓" : "Copy path"}
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </li>
          );
        })}
      </ul>
      {note && <p className={`mt-2 break-all text-xs ${NOTICE_CLASS[note.tone]}`} role="status">{note.text}</p>}
    </section>
  );
}
