import { useEffect, useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { getReport } from "../api/client";
import FileHeatmap from "../components/FileHeatmap";
import FindingCard from "../components/FindingCard";
import RiskScore from "../components/RiskScore";
import type { Report as AuditReport, Severity } from "../types";

type SeverityFilter = "all" | "critical" | "high" | "medium" | "low";

const severityOrder: Severity[] = ["critical", "high", "medium", "low", "info"];
const severityStyles: Record<Severity, string> = {
  critical: "border-red-500/30 bg-red-500/10 text-red-300",
  high: "border-orange-500/30 bg-orange-500/10 text-orange-300",
  medium: "border-yellow-500/30 bg-yellow-500/10 text-yellow-200",
  low: "border-sky-500/30 bg-sky-500/10 text-sky-300",
  info: "border-slate-700 bg-slate-800 text-slate-300",
};

const llmDropReasonLabels: Record<string, string> = {
  dedupe: "duplicate",
  duplicate: "duplicate",
  low_confidence: "low confidence",
  min_confidence: "low confidence",
  no_line: "no line",
  test_file: "test file",
  unknown_file: "unknown file",
};

function ReportSkeleton() {
  return (
    <main aria-label="Loading report" className="mx-auto max-w-6xl animate-pulse px-4 py-10 sm:px-6">
      <div className="h-4 w-28 rounded bg-slate-800" />
      <div className="mt-8 h-8 max-w-xl rounded bg-slate-800" />
      <div className="mt-3 h-4 w-64 rounded bg-slate-800" />
      <div className="mt-8 grid gap-5 md:grid-cols-[15rem_minmax(0,1fr)]">
        <div className="h-60 rounded-2xl border border-slate-800 bg-slate-900" />
        <div className="h-60 rounded-2xl border border-slate-800 bg-slate-900" />
      </div>
      <div className="mt-6 h-64 rounded-2xl border border-slate-800 bg-slate-900" />
      <div className="mt-6 h-36 rounded-2xl border border-slate-800 bg-slate-900" />
    </main>
  );
}

function formatCreatedAt(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return new Intl.DateTimeFormat(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  }).format(date);
}

function fileExtension(filename: string): string {
  const basename = filename.split(/[\\/]/).pop() ?? filename;
  const dot = basename.lastIndexOf(".");
  return dot > 0 ? basename.slice(dot) : basename;
}

export default function Report() {
  const { id = "" } = useParams<{ id: string }>();
  const [report, setReport] = useState<AuditReport | null>(null);
  const [error, setError] = useState("");
  const [filter, setFilter] = useState<SeverityFilter>("all");
  const [selectedFile, setSelectedFile] = useState<string | null>(null);
  const [showTestFindings, setShowTestFindings] = useState(false);
  const [copyMessage, setCopyMessage] = useState("");
  const [expandedFindingIds, setExpandedFindingIds] = useState<Set<string>>(
    () => new Set(),
  );

  useEffect(() => {
    let active = true;
    setReport(null);
    setError("");
    setFilter("all");
    setSelectedFile(null);
    setShowTestFindings(false);
    setExpandedFindingIds(new Set());
    getReport(id)
      .then((result) => {
        if (active) setReport(result);
      })
      .catch((reason: unknown) => {
        if (active) {
          setError(reason instanceof Error ? reason.message : "Unable to load this report.");
        }
      });
    return () => {
      active = false;
    };
  }, [id]);

  const testFiles = useMemo(
    () => new Set(report?.file_risks.filter((file) => file.is_test_file).map((file) => file.file)),
    [report],
  );

  if (!report && !error) return <ReportSkeleton />;

  if (error) {
    const notFound = error.toLowerCase().includes("report not found");
    return (
      <main className="mx-auto flex min-h-[calc(100vh-9rem)] max-w-3xl flex-col items-center justify-center px-4 py-16 text-center sm:px-6">
        <div className="flex h-14 w-14 items-center justify-center rounded-2xl border border-slate-800 bg-slate-900 text-2xl text-slate-400">
          {notFound ? "?" : "!"}
        </div>
        <h1 className="mt-5 text-2xl font-semibold tracking-tight text-white">
          {notFound ? "Report not found" : "Could not load this report"}
        </h1>
        <p className="mt-2 max-w-md text-sm leading-6 text-slate-400">
          {notFound
            ? "This report may have expired or the link may be incorrect. Start a new audit to get a fresh report."
            : error}
        </p>
        <Link
          className="mt-6 rounded-xl bg-gradient-to-r from-emerald-400 to-cyan-400 px-5 py-3 text-sm font-bold text-slate-950 transition hover:brightness-110 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300 focus-visible:ring-offset-2 focus-visible:ring-offset-slate-950"
          to="/"
        >
          Back to home
        </Link>
      </main>
    );
  }

  if (!report) return null;

  const hiddenTestFindingCount = report.findings.filter((finding) =>
    testFiles.has(finding.file),
  ).length;
  const findings = report.findings.filter((finding) => {
    if (!showTestFindings && testFiles.has(finding.file)) return false;
    if (filter !== "all" && finding.severity !== filter) return false;
    return selectedFile === null || finding.file === selectedFile;
  });
  const filters: SeverityFilter[] = ["all", "critical", "high", "medium", "low"];
  const skippedFileExamples = [
    ...new Set(report.stats.files_skipped.map(({ file }) => fileExtension(file))),
  ].slice(0, 2);
  const llmDropReasons = Object.entries(
    report.stats.llm_findings_dropped_by_reason ?? {},
  )
    .filter(([, count]) => count > 0)
    .map(
      ([reason, count]) =>
        `${count} ${llmDropReasonLabels[reason] ?? reason.replace(/_/g, " ")}`,
    )
    .join(", ");

  function setFindingExpanded(findingId: string, expanded: boolean) {
    setExpandedFindingIds((current) => {
      const next = new Set(current);
      if (expanded) next.add(findingId);
      else next.delete(findingId);
      return next;
    });
  }

  function setAllFindingsExpanded(expanded: boolean) {
    setExpandedFindingIds(
      expanded ? new Set(findings.map((finding) => finding.id)) : new Set(),
    );
  }

  async function copyReportLink() {
    try {
      await navigator.clipboard.writeText(window.location.href);
      setCopyMessage("Report link copied.");
    } catch {
      setCopyMessage("Unable to copy the link. Copy it from your browser address bar.");
    }
  }

  return (
    <main className="mx-auto max-w-6xl px-4 py-8 sm:px-6 sm:py-10">
      <Link
        className="inline-flex items-center gap-2 text-sm text-cyan-300 transition hover:text-cyan-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
        to="/"
      >
        <span aria-hidden="true">←</span> New audit
      </Link>

      <header className="mt-6 flex flex-col gap-5 border-b border-slate-800 pb-6 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0">
          <h1 className="text-2xl font-semibold leading-tight tracking-tight text-white sm:text-3xl">
            {report.pr_title}
          </h1>
          <div className="mt-3 flex flex-wrap items-center gap-x-3 gap-y-2 text-sm text-slate-400">
            <span>
              by <span className="font-medium text-slate-200">{report.pr_author}</span>
            </span>
            <span aria-hidden="true" className="text-slate-700">·</span>
            <time dateTime={report.created_at}>{formatCreatedAt(report.created_at)}</time>
            <span aria-hidden="true" className="text-slate-700">·</span>
            <a
              className="inline-flex items-center gap-1 text-cyan-300 transition hover:text-cyan-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
              href={report.pr_url}
              rel="noreferrer"
              target="_blank"
            >
              View pull request
              <svg aria-hidden="true" className="h-3.5 w-3.5" fill="none" viewBox="0 0 16 16">
                <path d="M6 3h7v7M13 3 6.5 9.5M11 9v4H3V5h4" stroke="currentColor" strokeLinecap="round" strokeLinejoin="round" strokeWidth="1.3" />
              </svg>
            </a>
          </div>
        </div>
        <div className="flex shrink-0 flex-col items-start gap-1 sm:items-end">
          <button
            className="inline-flex items-center gap-2 rounded-xl border border-slate-700 bg-slate-900 px-3.5 py-2.5 text-sm font-medium text-slate-200 transition hover:border-slate-600 hover:bg-slate-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
            onClick={() => void copyReportLink()}
            type="button"
          >
            <svg aria-hidden="true" className="h-4 w-4 text-slate-400" fill="none" viewBox="0 0 20 20">
              <rect height="11" rx="2" stroke="currentColor" strokeWidth="1.4" width="9" x="7" y="6" />
              <path d="M13 6V4a1 1 0 0 0-1-1H5a1 1 0 0 0-1 1v9a1 1 0 0 0 1 1h2" stroke="currentColor" strokeWidth="1.4" />
            </svg>
            Copy link
          </button>
          {copyMessage && (
            <span aria-live="polite" className="text-xs text-slate-400">
              {copyMessage}
            </span>
          )}
        </div>
      </header>

      <div className="mt-6 grid gap-5 md:grid-cols-[15rem_minmax(0,1fr)]">
        <RiskScore level={report.risk_level} score={report.risk_score} />
        <section className="rounded-2xl border border-slate-800 bg-slate-900 p-5 shadow-lg shadow-black/10 sm:p-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h2 className="text-lg font-semibold tracking-tight text-white">Audit summary</h2>
            <span className="text-xs text-slate-500">
              {report.stats.files_analyzed} {report.stats.files_analyzed === 1 ? "file" : "files"} analyzed
            </span>
          </div>
          <p className="mt-3 text-sm leading-6 text-slate-300">{report.summary}</p>
          <div aria-label="Finding counts by severity" className="mt-5 flex flex-wrap gap-2">
            {severityOrder.map((severity) => (
              <span
                className={`rounded-full border px-2.5 py-1 text-xs font-medium capitalize ${severityStyles[severity]}`}
                key={severity}
              >
                {report.stats[severity]} {severity}
              </span>
            ))}
          </div>
          {report.stats.truncated && (
            <p className="mt-4 text-xs text-amber-300">
              The pull request diff was truncated; this report may not include every changed line.
            </p>
          )}
        </section>
      </div>

      {report.llm.error && (
        <div className="mt-5 rounded-xl border border-amber-500/30 bg-amber-400/10 px-4 py-3 text-sm text-amber-200" role="status">
          AI review unavailable, showing rule-based results only.
        </div>
      )}

      <div className="mt-6">
        <FileHeatmap
          files={report.file_risks}
          onSelectFile={setSelectedFile}
          selectedFile={selectedFile}
        />
      </div>

      <section className="mt-8">
        <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
          <div>
            <h2 className="text-xl font-semibold tracking-tight text-white">Findings</h2>
            <p className="mt-1 text-sm text-slate-400">
              {findings.length} {findings.length === 1 ? "finding" : "findings"} shown
              {selectedFile && (
                <span className="break-all"> in <code className="font-mono text-slate-300">{selectedFile}</code></span>
              )}
            </p>
          </div>
          <label className="inline-flex w-fit cursor-pointer items-center gap-2.5 text-sm text-slate-300">
            <input
              checked={showTestFindings}
              className="h-4 w-4 rounded border-slate-600 bg-slate-900 text-emerald-400 accent-emerald-400 focus-visible:ring-2 focus-visible:ring-cyan-400"
              onChange={(event) => setShowTestFindings(event.target.checked)}
              type="checkbox"
            />
            Show test file findings
          </label>
        </div>

        <div aria-label="Filter findings by severity" className="mt-4 flex flex-wrap gap-2">
          {filters.map((item) => {
            const count =
              item === "all" ? report.findings.length : report.stats[item];
            const active = filter === item;
            return (
              <button
                aria-pressed={active}
                className={`rounded-full border px-3 py-1.5 text-xs font-medium capitalize transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 ${
                  active
                    ? "border-cyan-400/50 bg-cyan-400/10 text-cyan-200"
                    : "border-slate-800 bg-slate-900 text-slate-400 hover:border-slate-700 hover:text-slate-200"
                }`}
                key={item}
                onClick={() => setFilter(item)}
                type="button"
              >
                {item} <span className="ml-1 opacity-70">{count}</span>
              </button>
            );
          })}
        </div>

        {!showTestFindings && hiddenTestFindingCount > 0 && (
          <p className="mt-3 text-xs text-slate-500">
            {hiddenTestFindingCount} {hiddenTestFindingCount === 1 ? "finding" : "findings"} in test files hidden.
          </p>
        )}

        {report.stats.files_skipped.length > 0 && (
          <p className="mt-3 text-xs text-amber-300">
            {report.stats.files_skipped.length}{" "}
            {report.stats.files_skipped.length === 1 ? "file was" : "files were"} not covered by rule checks
            {skippedFileExamples.length > 0 &&
              ` (e.g. ${skippedFileExamples.join(", ")})`}
            .
          </p>
        )}

        <div className="mt-4 flex gap-2">
          <button
            className="rounded-lg border border-slate-800 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 transition hover:border-slate-700 hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
            onClick={() => setAllFindingsExpanded(true)}
            type="button"
          >
            Expand all
          </button>
          <button
            className="rounded-lg border border-slate-800 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 transition hover:border-slate-700 hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
            onClick={() => setAllFindingsExpanded(false)}
            type="button"
          >
            Collapse all
          </button>
        </div>

        <div className="mt-4 space-y-3">
          {findings.length ? (
            findings.map((finding) => (
              <FindingCard
                expanded={expandedFindingIds.has(finding.id)}
                finding={finding}
                key={finding.id}
                onExpandedChange={(expanded) =>
                  setFindingExpanded(finding.id, expanded)
                }
              />
            ))
          ) : (
            report.findings.length === 0 ? (
              <div className="rounded-2xl border border-slate-800 bg-slate-900 px-5 py-6">
                <p className="font-medium text-slate-200">
                  No issues found by the checks that ran
                </p>
                <p className="mt-2 text-sm text-slate-400">
                  Languages covered:{" "}
                  {report.stats.languages_covered.length
                    ? report.stats.languages_covered.join(", ")
                    : "none"}
                </p>
                <p className="mt-1 text-sm text-slate-400">
                  {report.stats.files_analyzed_by_rules}{" "}
                  {report.stats.files_analyzed_by_rules === 1
                    ? "file checked"
                    : "files checked"}{" "}
                  by rules.
                </p>
                <details className="mt-3 text-sm text-slate-400">
                  <summary className="w-fit cursor-pointer transition hover:text-slate-200">
                    Skipped files ({report.stats.files_skipped.length})
                  </summary>
                  {report.stats.files_skipped.length ? (
                    <ul className="mt-2 space-y-1 pl-5">
                      {report.stats.files_skipped.map((file) => (
                        <li className="break-all" key={`${file.file}:${file.reason}`}>
                          <code className="font-mono text-slate-300">{file.file}</code>
                          {" — "}
                          {file.reason}
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p className="mt-2">No files were skipped.</p>
                  )}
                </details>
              </div>
            ) : (
              <div className="rounded-2xl border border-dashed border-slate-800 bg-slate-900/50 px-5 py-10 text-center">
                <p className="font-medium text-slate-200">No findings match these filters.</p>
                <p className="mt-1 text-sm text-slate-500">
                  Try another severity or show findings from test files.
                </p>
              </div>
            )
          )}
        </div>
      </section>

      <footer className="mt-10 border-t border-slate-800 pt-5 text-xs text-slate-500">
        {!report.llm.enabled ? (
          "Rule-based checks only (AI review off)"
        ) : report.llm.error ? (
          "AI review unavailable"
        ) : (
          <>
            Reviewed with {report.llm.provider} · {report.llm.model} ·{" "}
            {report.llm.input_tokens + report.llm.output_tokens} tokens ·{" "}
            {report.llm.duration_seconds.toFixed(1)}s
          </>
        )}
        {report.llm.enabled && !report.llm.error && (
          <p className="mt-1">
            AI review: {report.stats.llm_findings_kept}{" "}
            {report.stats.llm_findings_kept === 1 ? "finding" : "findings"} (
            {report.stats.llm_findings_dropped} dropped
            {llmDropReasons ? `: ${llmDropReasons}` : ""})
          </p>
        )}
      </footer>
    </main>
  );
}
