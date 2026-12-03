import PrInput from "../components/PrInput";

export default function Home() {
  return (
    <main className="mx-auto flex min-h-screen max-w-3xl flex-col items-center justify-center px-6 text-center">
      <p className="mb-3 text-sm font-semibold uppercase tracking-[0.25em] text-cyan-400">
        Pull request risk review
      </p>
      <h1 className="text-5xl font-bold tracking-tight text-white">aicode-auditor</h1>
      <p className="mt-4 max-w-xl text-lg text-slate-300">
        TODO: Introduce the AI-generated code risk audit.
      </p>
      <div className="mt-10 w-full">
        <PrInput />
      </div>
    </main>
  );
}
