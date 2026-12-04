import { ApiError } from "../api";

export type NoticeTone = "info" | "error";
export interface Notice {
  text: string;
  tone: NoticeTone;
}

/**
 * Turn a failed request into something to show. HTTP 409 means "nothing to do, the state is
 * already what you asked for" (already quarantined, already scanning, already tampered), so it
 * is informational. Anything else is a real error.
 */
export function toNotice(e: unknown, fallback = "Request failed"): Notice {
  if (e instanceof ApiError) return { text: e.message, tone: e.status === 409 ? "info" : "error" };
  return { text: e instanceof Error ? e.message : fallback, tone: "error" };
}

export const NOTICE_CLASS: Record<NoticeTone, string> = {
  info: "text-slate-300",
  error: "text-critical",
};
