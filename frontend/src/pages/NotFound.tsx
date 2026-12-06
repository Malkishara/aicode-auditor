import { Link } from "react-router-dom";

export default function NotFound() {
  return (
    <main className="mx-auto flex min-h-[calc(100vh-9rem)] max-w-3xl flex-col items-center justify-center px-4 py-16 text-center sm:px-6">
      <p className="bg-gradient-to-r from-emerald-300 to-cyan-300 bg-clip-text text-6xl font-bold tracking-tight text-transparent">
        404
      </p>
      <h1 className="mt-4 text-2xl font-semibold tracking-tight text-white">
        This page wandered off.
      </h1>
      <p className="mt-2 text-sm text-slate-400">
        The page you’re looking for doesn’t exist.
      </p>
      <Link
        className="mt-6 rounded-xl border border-slate-700 bg-slate-900 px-4 py-2.5 text-sm font-medium text-slate-200 transition hover:bg-slate-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
        to="/"
      >
        Back to home
      </Link>
    </main>
  );
}
