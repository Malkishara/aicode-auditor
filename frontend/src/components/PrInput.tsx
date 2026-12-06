import { useState, type FormEvent } from "react";

const examples = [
  "https://github.com/Malkishara/aicode-auditor/pull/2",
  "https://github.com/tiangolo/fastapi/pull/1",
];
const pullRequestUrlPattern =
  /^https:\/\/github\.com\/[^/\s?#]+\/[^/\s?#]+\/pull\/\d+\/?$/i;

type PrInputProps = {
  busy: boolean;
  onAudit: (prUrl: string, useLlm: boolean) => void;
};

export default function PrInput({ busy, onAudit }: PrInputProps) {
  const [prUrl, setPrUrl] = useState("");
  const [useLlm, setUseLlm] = useState(true);
  const [error, setError] = useState("");

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmedUrl = prUrl.trim();
    if (!pullRequestUrlPattern.test(trimmedUrl)) {
      setError("Enter a GitHub pull request URL like https://github.com/owner/repo/pull/123.");
      return;
    }
    setError("");
    onAudit(trimmedUrl, useLlm);
  }

  return (
    <div>
      <form
        className="rounded-2xl border border-slate-800 bg-slate-900 p-3 shadow-xl shadow-black/20 sm:p-4"
        onSubmit={handleSubmit}
      >
        <label className="sr-only" htmlFor="pr-url">
          GitHub pull request URL
        </label>
        <div className="flex flex-col gap-3 sm:flex-row">
          <input
            aria-describedby={error ? "pr-url-error" : undefined}
            aria-invalid={Boolean(error)}
            autoComplete="url"
            className="min-w-0 flex-1 rounded-xl border border-slate-700 bg-slate-950 px-4 py-3.5 text-sm text-white outline-none transition placeholder:text-slate-500 focus:border-cyan-400 focus-visible:ring-2 focus-visible:ring-cyan-400/40 disabled:opacity-60"
            id="pr-url"
            onChange={(event) => {
              setPrUrl(event.target.value);
              if (error) setError("");
            }}
            placeholder="https://github.com/owner/repo/pull/123"
            inputMode="url"
            type="text"
            value={prUrl}
            disabled={busy}
          />
          <button
            className="flex shrink-0 items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-emerald-400 to-cyan-400 px-6 py-3.5 text-sm font-bold text-slate-950 shadow-lg shadow-emerald-950/30 transition hover:brightness-110 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-300 focus-visible:ring-offset-2 focus-visible:ring-offset-slate-900 disabled:cursor-not-allowed disabled:opacity-60"
            disabled={busy}
            type="submit"
          >
            {busy && (
              <span
                aria-hidden="true"
                className="h-4 w-4 animate-spin rounded-full border-2 border-slate-950/40 border-t-slate-950"
              />
            )}
            {busy ? "Auditing…" : "Audit PR"}
          </button>
        </div>
        {error && (
          <p className="mt-3 text-left text-sm text-red-300" id="pr-url-error" role="alert">
            {error}
          </p>
        )}
        <div className="mt-4 flex flex-col gap-3 border-t border-slate-800 pt-4 sm:flex-row sm:items-center sm:justify-between">
          <label className="inline-flex w-fit cursor-pointer items-center gap-3 text-sm text-slate-300">
            <input
              checked={useLlm}
              className="peer sr-only"
              disabled={busy}
              onChange={(event) => setUseLlm(event.target.checked)}
              type="checkbox"
            />
            <span className="relative h-6 w-11 rounded-full bg-slate-700 transition peer-checked:bg-emerald-500/80 peer-focus-visible:outline-none peer-focus-visible:ring-2 peer-focus-visible:ring-cyan-400 peer-focus-visible:ring-offset-2 peer-focus-visible:ring-offset-slate-900">
              <span
                className={`absolute left-1 top-1 h-4 w-4 rounded-full bg-white transition-transform ${
                  useLlm ? "translate-x-5" : ""
                }`}
              />
            </span>
            Use AI review
            <span className="text-xs text-slate-500">{useLlm ? "On" : "Off"}</span>
          </label>
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-left text-xs text-slate-500 sm:justify-end">
            <span className="mr-1">Try an example:</span>
            {examples.map((example, index) => (
              <button
                className="rounded-md text-cyan-300 underline decoration-cyan-300/30 underline-offset-2 transition hover:text-cyan-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
                key={example}
                onClick={() => {
                  setPrUrl(example);
                  setError("");
                }}
                type="button"
              >
                {index === 0 ? "aicode-auditor #2" : "FastAPI #1"}
              </button>
            ))}
          </div>
        </div>
      </form>
    </div>
  );
}
