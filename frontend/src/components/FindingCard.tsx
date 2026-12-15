import type { Finding, Severity } from "../types";

type FindingCardProps = {
  finding: Finding;
  expanded: boolean;
  onExpandedChange: (expanded: boolean) => void;
};

const severityStyles: Record<Severity, string> = {
  critical: "border-red-500/30 bg-red-500/10 text-red-300",
  high: "border-orange-500/30 bg-orange-500/10 text-orange-300",
  medium: "border-yellow-500/30 bg-yellow-500/10 text-yellow-200",
  low: "border-sky-500/30 bg-sky-500/10 text-sky-300",
  info: "border-slate-700 bg-slate-800 text-slate-300",
};

function readableCategory(category: Finding["category"]): string {
  return category.replace(/_/g, " ");
}

export default function FindingCard({
  finding,
  expanded,
  onExpandedChange,
}: FindingCardProps) {
  const contentId = `finding-${finding.id.replace(/[^a-zA-Z0-9_-]/g, "-")}`;

  return (
    <article className="overflow-hidden rounded-2xl border border-slate-800 bg-slate-900 shadow-lg shadow-black/10">
      <button
        aria-controls={contentId}
        aria-expanded={expanded}
        className="flex w-full items-start justify-between gap-4 p-4 text-left transition hover:bg-slate-800/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-cyan-400 sm:p-5"
        onClick={() => onExpandedChange(!expanded)}
        type="button"
      >
        <span className="min-w-0">
          <span className="mb-2 flex flex-wrap items-center gap-2">
            <span className={`rounded-full border px-2.5 py-1 text-[11px] font-semibold uppercase tracking-wide ${severityStyles[finding.severity]}`}>
              {finding.severity}
            </span>
            <span className="rounded-full border border-slate-700 bg-slate-800/70 px-2.5 py-1 text-[11px] capitalize text-slate-300">
              {readableCategory(finding.category)}
            </span>
            <span className="rounded-full border border-slate-700 px-2.5 py-1 text-[11px] text-slate-400">
              {finding.source === "llm" ? "AI" : "rule"}
              {finding.confidence !== null &&
                ` · ${Math.round(finding.confidence * 100)}%`}
            </span>
          </span>
          <span className="block font-semibold leading-snug text-white">{finding.title}</span>
          <span className="mt-2 block truncate font-mono text-xs text-slate-500">
            {finding.file}
            {finding.line !== null ? `:${finding.line}` : ""}
          </span>
          <span className="mt-2 block truncate text-sm text-slate-400">
            {finding.description}
          </span>
        </span>
        <svg
          aria-hidden="true"
          className={`mt-1 h-5 w-5 shrink-0 text-slate-500 transition-transform ${expanded ? "rotate-180" : ""}`}
          fill="none"
          viewBox="0 0 20 20"
        >
          <path
            d="m5 7.5 5 5 5-5"
            stroke="currentColor"
            strokeLinecap="round"
            strokeLinejoin="round"
            strokeWidth="1.6"
          />
        </svg>
      </button>
      <div
        aria-hidden={!expanded}
        className={`grid transition-[grid-template-rows] duration-300 ease-in-out ${
          expanded ? "grid-rows-[1fr]" : "grid-rows-[0fr]"
        }`}
        id={contentId}
      >
        <div className="min-h-0 overflow-hidden">
          <div className="space-y-4 border-t border-slate-800 px-4 py-4 sm:px-5 sm:py-5">
            <p className="whitespace-pre-line text-sm leading-6 text-slate-300">
              {finding.description}
            </p>
            {finding.snippet && (
              <pre className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-950 p-4 text-xs leading-5 text-slate-300">
                <code>{finding.snippet}</code>
              </pre>
            )}
            {finding.suggestion && (
              <div className="rounded-xl border border-emerald-500/20 bg-emerald-400/5 p-4">
                <h4 className="text-xs font-semibold uppercase tracking-wider text-emerald-300">
                  Suggested fix
                </h4>
                <p className="mt-2 whitespace-pre-line text-sm leading-6 text-slate-300">
                  {finding.suggestion}
                </p>
              </div>
            )}
          </div>
        </div>
      </div>
    </article>
  );
}
