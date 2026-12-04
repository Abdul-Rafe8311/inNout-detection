import type { Row } from "../hooks/useAegisSocket";
import type { DriveState, Stats } from "../types/telemetry";

/**
 * The files of the scan(s) the operator is looking at right now: every connected drive's
 * current scan, or, when no drive is connected, the most recent scan that produced results.
 * Earlier scans stay in the audit log and in "all scans" mode, but never inflate live totals.
 */
export function sessionFiles(files: Row[], drives: DriveState[]): Row[] {
  const active = new Set(drives.map((d) => d.scan_id));
  if (active.size === 0 && files.length > 0) active.add(files[files.length - 1].scan_id);
  return files.filter((f) => active.has(f.scan_id));
}

/** Tier totals of exactly the rows given (enrichment already folded into each row's tier). */
export function tally(files: Row[]): Stats {
  const s: Stats = { total: files.length, safe: 0, suspicious: 0, critical: 0, scans_completed: 0 };
  for (const f of files) {
    if (f.tier === "SAFE") s.safe += 1;
    else if (f.tier === "SUSPICIOUS") s.suspicious += 1;
    else s.critical += 1;
  }
  return s;
}
