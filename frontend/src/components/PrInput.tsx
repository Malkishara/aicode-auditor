export default function PrInput() {
  return (
    <form
      className="mx-auto flex max-w-2xl flex-col gap-3 rounded-xl border border-slate-700 bg-slate-800/60 p-4 sm:flex-row"
      onSubmit={(event) => {
        event.preventDefault();
        window.location.hash = "/report";
      }}
    >
      <label className="sr-only" htmlFor="pr-url">
        GitHub pull request URL
      </label>
      <input
        className="min-w-0 flex-1 rounded-lg border border-slate-600 bg-slate-900 px-4 py-3 text-white outline-none placeholder:text-slate-500 focus:border-cyan-400"
        id="pr-url"
        placeholder="https://github.com/owner/repo/pull/123"
        type="url"
      />
      <button
        className="rounded-lg bg-cyan-400 px-5 py-3 font-semibold text-slate-950 transition hover:bg-cyan-300"
        type="submit"
      >
        Audit PR
      </button>
    </form>
  );
}
