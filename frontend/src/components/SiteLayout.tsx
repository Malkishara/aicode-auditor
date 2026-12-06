import { Link, Outlet } from "react-router-dom";

export default function SiteLayout() {
  return (
    <div className="flex min-h-screen flex-col bg-slate-950">
      <header className="border-b border-slate-900">
        <div className="mx-auto flex h-16 max-w-6xl items-center justify-between px-4 sm:px-6">
          <Link
            className="inline-flex items-center gap-2.5 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
            to="/"
          >
            <span className="flex h-7 w-7 items-center justify-center rounded-lg bg-gradient-to-br from-emerald-400 to-cyan-400 text-xs font-black text-slate-950">
              A
            </span>
            <span className="text-sm font-semibold tracking-tight text-slate-100">
              aicode-auditor
            </span>
          </Link>
          <a
            className="rounded-md text-sm text-slate-400 transition hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
            href="https://github.com/Malkishara/aicode-auditor"
            rel="noreferrer"
            target="_blank"
          >
            GitHub
          </a>
        </div>
      </header>
      <div className="flex-1">
        <Outlet />
      </div>
      <footer className="border-t border-slate-900">
        <div className="mx-auto flex max-w-6xl flex-col gap-2 px-4 py-5 text-xs text-slate-500 sm:flex-row sm:items-center sm:justify-between sm:px-6">
          <span>Built with FastAPI, React and Claude/Ollama</span>
          <a
            className="w-fit rounded-md transition hover:text-slate-300 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
            href="https://github.com/Malkishara/aicode-auditor"
            rel="noreferrer"
            target="_blank"
          >
            View source on GitHub
          </a>
        </div>
      </footer>
    </div>
  );
}
