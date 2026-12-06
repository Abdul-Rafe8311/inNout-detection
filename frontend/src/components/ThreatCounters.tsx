import { useEffect, useRef, useState } from "react";
import Hint from "./Hint";
import type { Stats } from "../types/telemetry";

function useAnimatedNumber(target: number, ms = 400): number {
  const [value, setValue] = useState(target);
  const current = useRef(target);
  useEffect(() => {
    const from = current.current;
    const start = performance.now();
    let raf = 0;
    const tick = (t: number) => {
      const p = Math.min(1, (t - start) / ms);
      current.current = Math.round(from + (target - from) * p);
      setValue(current.current);
      if (p < 1) raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [target, ms]);
  return value;
}

function Counter({ label, value, color }: { label: string; value: number; color: string }) {
  const shown = useAnimatedNumber(value);
  return (
    <div className="rounded-lg border border-line bg-card p-4">
      <div className="text-xs uppercase tracking-wider text-slate-400">{label}</div>
      <div className={`mt-1 font-mono text-4xl font-semibold tabular-nums ${color}`} aria-label={`${label}: ${value}`}>
        {shown}
      </div>
    </div>
  );
}

interface Props {
  stats: Stats; // totals for exactly what is shown below
  allTime: Stats; // cumulative for this server run
  auditLength: number | null;
  showAll: boolean;
  onShowAll: (v: boolean) => void;
}

export default function ThreatCounters({ stats, allTime, auditLength, showAll, onShowAll }: Props) {
  return (
    <section aria-label="Threat counters" className="space-y-2">
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Counter label={showAll ? "Total scanned (all scans)" : "Total scanned (current scan)"} value={stats.total} color="text-slate-100" />
        <Counter label="Safe" value={stats.safe} color="text-safe" />
        <Counter label="Suspicious" value={stats.suspicious} color="text-suspicious" />
        <Counter label="Critical" value={stats.critical} color="text-critical" />
      </div>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-500">
        <span>
          All-time since the server started: {allTime.total} files in {allTime.scans_completed} scans
          {auditLength !== null && ` · ${auditLength} audit-log records`}
        </span>
        <label className="flex cursor-pointer items-center gap-1.5 text-slate-400">
          <input type="checkbox" checked={showAll} onChange={(e) => onShowAll(e.target.checked)} />
          Include earlier scans
          <Hint text="By default the Live tab shows only the scan you are looking at. Tick this to include every earlier scan since the server started. The audit log always keeps all of them." />
        </label>
      </div>
    </section>
  );
}
