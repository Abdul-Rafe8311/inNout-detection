/** A small "?" badge that explains a term on hover or keyboard focus (native tooltip). */
export default function Hint({ text }: { text: string }) {
  return (
    <span
      tabIndex={0}
      role="note"
      title={text}
      aria-label={`Help: ${text}`}
      className="ml-1.5 inline-flex h-4 w-4 cursor-help items-center justify-center rounded-full border border-line align-middle text-[10px] font-semibold text-slate-400 hover:border-live hover:text-live focus:border-live focus:text-live focus:outline-none"
    >
      ?
    </span>
  );
}
