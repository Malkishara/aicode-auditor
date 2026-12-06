import type { FileRisk, RiskLevel } from "../types";

type FileHeatmapProps = {
  files: FileRisk[];
  selectedFile: string | null;
  onSelectFile: (file: string | null) => void;
};

const levelStyles: Record<RiskLevel, { bar: string; label: string }> = {
  critical: { bar: "bg-red-500", label: "text-red-400" },
  high: { bar: "bg-orange-500", label: "text-orange-400" },
  medium: { bar: "bg-yellow-500", label: "text-yellow-300" },
  low: { bar: "bg-sky-500", label: "text-sky-400" },
};

function compactFileName(file: string): string {
  const separator = Math.max(file.lastIndexOf("/"), file.lastIndexOf("\\"));
  const directory = file.slice(0, separator + 1);
  const name = file.slice(separator + 1);
  if (name.length <= 25) return file;
  const extensionIndex = name.lastIndexOf(".");
  const extension = extensionIndex > 0 ? name.slice(extensionIndex) : "";
  const stem = extension ? name.slice(0, extensionIndex) : name;
  return `${directory}${stem.slice(0, 12)}…${stem.slice(-8)}${extension}`;
}

export default function FileHeatmap({
  files,
  selectedFile,
  onSelectFile,
}: FileHeatmapProps) {
  return (
    <section className="rounded-2xl border border-slate-800 bg-slate-900 p-5 shadow-lg shadow-black/10 sm:p-6">
      <div className="mb-5 flex flex-wrap items-end justify-between gap-2">
        <div>
          <h2 className="text-lg font-semibold tracking-tight text-white">File risk</h2>
          <p className="mt-1 text-sm text-slate-400">Select a file to filter its findings.</p>
        </div>
        {selectedFile && (
          <button
            className="rounded-lg px-2 py-1 text-sm text-cyan-300 transition hover:bg-slate-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
            onClick={() => onSelectFile(null)}
            type="button"
          >
            Clear file filter
          </button>
        )}
      </div>
      {files.length ? (
        <ul className="space-y-2">
          {files.map((file) => (
            <li key={file.file}>
              <button
                aria-pressed={selectedFile === file.file}
                className={`grid w-full grid-cols-[minmax(0,1fr)_2.5rem] items-center gap-x-4 gap-y-2 rounded-xl border p-3 text-left transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 sm:grid-cols-[minmax(0,1fr)_minmax(6rem,0.8fr)_2.5rem_5.5rem] ${
                  selectedFile === file.file
                    ? "border-cyan-500/60 bg-cyan-400/5"
                    : "border-transparent hover:border-slate-700 hover:bg-slate-800/60"
                }`}
                onClick={() =>
                  onSelectFile(selectedFile === file.file ? null : file.file)
                }
                type="button"
              >
                <span className="flex min-w-0 items-center gap-2">
                  <span
                    className="truncate font-mono text-xs text-slate-200 sm:hidden"
                    title={file.file}
                  >
                    {compactFileName(file.file)}
                  </span>
                  <span className="hidden truncate font-mono text-xs text-slate-200 sm:inline" title={file.file}>
                    {file.file}
                  </span>
                  {file.is_test_file && (
                    <span className="shrink-0 rounded-md border border-slate-700 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-slate-400">
                      test
                    </span>
                  )}
                </span>
                <span className="col-span-2 flex items-center gap-3 sm:col-span-1">
                  <span className="h-2 flex-1 overflow-hidden rounded-full bg-slate-800">
                    <span
                      className={`block h-full rounded-full transition-[width] duration-700 ${levelStyles[file.level].bar}`}
                      style={{ width: `${Math.min(100, Math.max(0, file.score))}%` }}
                    />
                  </span>
                  <span className="w-7 text-right text-xs tabular-nums text-slate-400 sm:hidden">
                    {file.score}
                  </span>
                </span>
                <span className={`hidden text-right text-sm font-semibold tabular-nums sm:block ${levelStyles[file.level].label}`}>
                  {file.score}
                </span>
                <span className="col-start-2 row-start-1 text-right text-xs text-slate-400 sm:col-start-auto sm:row-auto">
                  {file.finding_count} {file.finding_count === 1 ? "finding" : "findings"}
                </span>
              </button>
            </li>
          ))}
        </ul>
      ) : (
        <p className="rounded-xl border border-dashed border-slate-800 px-4 py-8 text-center text-sm text-slate-500">
          No file risks were returned for this audit.
        </p>
      )}
    </section>
  );
}
