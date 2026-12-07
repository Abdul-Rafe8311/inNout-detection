import { useEffect, useState } from "react";
import { fileUrl, getCourseMap } from "../api";
import type { CourseRow } from "../types/telemetry";

const STATUS: Record<CourseRow["status"], { label: string; cls: string }> = {
  implemented: { label: "Implemented", cls: "text-safe bg-safe/15 border-safe/40" },
  partial: { label: "Partial", cls: "text-suspicious bg-suspicious/15 border-suspicious/40" },
  not_built: { label: "Not built", cls: "text-critical bg-critical/15 border-critical/40" },
};

function Faq({ q, children }: { q: string; children: React.ReactNode }) {
  return (
    <div>
      <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">{q}</h3>
      <div className="mt-1 space-y-1 text-sm text-slate-400">{children}</div>
    </div>
  );
}

function Walkthrough() {
  return (
    <details className="rounded-lg border border-line bg-card p-4">
      <summary className="cursor-pointer text-sm font-medium text-slate-200">
        New user walkthrough &amp; FAQ
      </summary>
      <div className="mt-3 grid gap-4 lg:grid-cols-2">
        <Faq q="How does a scan work, start to finish?">
          <ol className="list-decimal space-y-1 pl-5">
            <li>A drive appears (a real USB stick, or <b>Simulate USB</b> for the virtual drive <code className="font-mono">Z:\</code>).</li>
            <li>Every file is read, never run, in 64 KB chunks: SHA-256, entropy, magic bytes, name tricks, hidden XOR, YARA rules and an Authenticode check.</li>
            <li>The result is scored (likelihood × impact) and given a tier, with plain-English reasons and MITRE ATT&amp;CK IDs.</li>
            <li>Only the file hash goes to threat-intel services. A known-malicious hash raises the tier; a known-good one can clear a false alarm.</li>
            <li>Each result is added to the tamper-evident audit log. You can quarantine a file and sign a report for the scan.</li>
          </ol>
        </Faq>
        <Faq q="What do the tiers mean?">
          <p><b className="text-safe">SAFE</b>: no indicators found. Not a guarantee, only that nothing we check for was present.</p>
          <p><b className="text-suspicious">SUSPICIOUS</b>: a weak signal, such as high entropy, a script type or a single-engine intel hit. Look before you open it.</p>
          <p><b className="text-critical">CRITICAL</b>: a strong signal, such as a disguised executable, a double extension, hidden XOR code, a YARA match or a known-malware hash. Do not open it.</p>
        </Faq>
        <Faq q="Why quarantine copies instead of deleting the original?">
          <p>
            Deleting is irreversible and a false positive would destroy someone's file. Quarantine
            keeps an encrypted AES-256-GCM copy as evidence and leaves the decision to you. Deleting
            the original is a separate, confirmed click, re-checks the file's hash first, and is
            refused for the demo drive. Exporting a copy back out is verified and logged.
          </p>
        </Faq>
        <Faq q="What is out of scope?">
          <ul className="list-disc space-y-1 pl-5">
            <li>Static analysis only: files are never run in a sandbox, so a brand-new threat can pass.</li>
            <li>BadUSB-style attacks (a device that pretends to be a keyboard) are <b>not</b> detected or blocked, and AEGIS cannot stop the OS from mounting a drive.</li>
            <li>Authenticode is checked for presence and structure, not for a trusted certificate chain.</li>
            <li>The local API has no login: it listens on localhost and checks request origins.</li>
          </ul>
        </Faq>
      </div>
    </details>
  );
}

export default function AboutPanel() {
  const [rows, setRows] = useState<CourseRow[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    getCourseMap()
      .then((r) => setRows(r.rows))
      .catch((e: unknown) => setError(e instanceof Error ? e.message : "Could not load the course map"));
  }, []);

  return (
    <div className="space-y-4">
    <Walkthrough />
    <section className="rounded-lg border border-line bg-card p-4">
      <h2 className="text-sm font-medium text-slate-200">What each lecture week became</h2>
      <p className="mt-1 text-xs text-slate-400">
        Plug in a drive. See the verdict (hashed, scored, checked against threat intel and
        cryptographically signed) before anyone opens a file. CIA = the security property each
        feature protects. File links open the source read-only, no internet needed.
      </p>
      {error && <p className="mt-3 text-sm text-critical" role="alert">{error}</p>}
      {!rows && !error && <p className="mt-3 text-sm text-slate-500">Loading…</p>}
      {rows && (
        <div className="mt-3 overflow-x-auto">
          <table className="w-full min-w-[56rem] text-left text-sm">
            <thead className="text-xs uppercase tracking-wider text-slate-500">
              <tr>
                <th className="py-2 pr-3 font-medium">Week</th>
                <th className="py-2 pr-3 font-medium">Topic</th>
                <th className="py-2 pr-3 font-medium">Where it lives in AEGIS USB</th>
                <th className="py-2 pr-3 font-medium">CIA</th>
                <th className="py-2 pr-3 font-medium">Status</th>
                <th className="py-2 font-medium">Files</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.week} className="border-t border-line/60 align-top">
                  <td className="py-2 pr-3 font-mono text-live">{r.week}</td>
                  <td className="py-2 pr-3 text-slate-200">{r.topic}</td>
                  <td className="py-2 pr-3 text-slate-300">
                    {r.feature}
                    {r.note && <span className="mt-1 block text-xs text-suspicious">Note: {r.note}</span>}
                  </td>
                  <td className="py-2 pr-3 font-mono text-xs text-slate-300">{r.cia}</td>
                  <td className="py-2 pr-3">
                    <span className={`whitespace-nowrap rounded border px-1.5 py-0.5 text-[11px] font-semibold ${STATUS[r.status].cls}`}>
                      {STATUS[r.status].label}
                    </span>
                  </td>
                  <td className="py-2">
                    <ul className="space-y-0.5">
                      {r.files.map((f) => (
                        <li key={f}>
                          <a href={fileUrl(f)} target="_blank" rel="noreferrer noopener"
                            className="break-all font-mono text-xs text-live underline decoration-dotted">
                            {f}
                          </a>
                        </li>
                      ))}
                    </ul>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
    </div>
  );
}
