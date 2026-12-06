import { useState } from "react";
import { useNavigate } from "react-router-dom";
import LoadingSteps from "../components/LoadingSteps";
import PrInput from "../components/PrInput";
import { auditPr } from "../api/client";

export default function Home() {
  const navigate = useNavigate();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function handleAudit(prUrl: string, useLlm: boolean) {
    setBusy(true);
    setError("");
    try {
      const report = await auditPr(prUrl, useLlm);
      navigate(`/report/${encodeURIComponent(report.id)}`);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "The audit could not be completed.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="relative isolate mx-auto flex min-h-[calc(100vh-9rem)] max-w-6xl flex-col items-center justify-center overflow-hidden px-4 py-16 text-center sm:px-6 sm:py-24">
      <div aria-hidden="true" className="pointer-events-none absolute inset-x-0 top-12 -z-10 mx-auto h-72 max-w-3xl rounded-full bg-gradient-to-r from-emerald-500/10 via-cyan-500/10 to-blue-500/10 blur-3xl" />
      <div className="mb-5 inline-flex items-center gap-2 rounded-full border border-slate-800 bg-slate-900/80 px-3 py-1.5 text-xs font-medium text-slate-300">
        <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
        Pull request risk review
      </div>
      <h1 className="bg-gradient-to-r from-emerald-300 via-cyan-300 to-sky-400 bg-clip-text text-4xl font-bold tracking-[-0.06em] text-transparent sm:text-6xl">
        aicode-auditor
      </h1>
      <p className="mt-5 text-xl font-medium tracking-tight text-white sm:text-2xl">
        Who reviews the code your AI wrote?
      </p>
      <p className="mt-3 max-w-2xl text-sm leading-6 text-slate-400 sm:text-base">
        Get a clear, actionable review of a GitHub pull request before risky code
        makes it to production.
      </p>

      <ul className="mt-7 flex flex-wrap justify-center gap-x-5 gap-y-2 text-sm text-slate-300">
        {[
          "Catch hallucinated packages",
          "Spot leaked secrets",
          "Flag risky patterns",
        ].map((item) => (
          <li className="flex items-center gap-2" key={item}>
            <svg aria-hidden="true" className="h-4 w-4 text-emerald-400" fill="none" viewBox="0 0 20 20">
              <path d="m5 10 3.2 3.2L15.5 6" stroke="currentColor" strokeLinecap="round" strokeLinejoin="round" strokeWidth="1.8" />
            </svg>
            {item}
          </li>
        ))}
      </ul>

      <div className="mt-9 w-full max-w-3xl">
        <PrInput busy={busy} onAudit={(prUrl, useLlm) => void handleAudit(prUrl, useLlm)} />
        {busy && (
          <div className="mx-auto mt-5 max-w-2xl rounded-2xl border border-slate-800 bg-slate-900/80 p-5">
            <p className="text-left text-sm font-semibold text-white">Review in progress</p>
            <LoadingSteps />
          </div>
        )}
        {error && !busy && (
          <div
            className="mt-5 flex items-start justify-between gap-4 rounded-xl border border-red-500/30 bg-red-500/10 px-4 py-3 text-left text-sm text-red-200"
            role="alert"
          >
            <span>{error}</span>
            <button
              aria-label="Dismiss error"
              className="shrink-0 rounded-md p-1 text-red-200 transition hover:bg-red-500/20 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-300"
              onClick={() => setError("")}
              type="button"
            >
              <svg aria-hidden="true" className="h-4 w-4" fill="none" viewBox="0 0 20 20">
                <path d="m5 5 10 10M15 5 5 15" stroke="currentColor" strokeLinecap="round" strokeWidth="1.7" />
              </svg>
            </button>
          </div>
        )}
      </div>
    </main>
  );
}
