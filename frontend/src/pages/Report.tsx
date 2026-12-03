import FileHeatmap from "../components/FileHeatmap";
import LoadingSteps from "../components/LoadingSteps";
import RiskScore from "../components/RiskScore";

export default function Report() {
  return (
    <main className="mx-auto min-h-screen max-w-5xl px-6 py-12">
      <a className="text-sm text-cyan-400 hover:text-cyan-300" href="#/">
        &larr; Back to home
      </a>
      <h1 className="mt-6 text-3xl font-bold text-white">Audit report</h1>
      <p className="mt-2 text-slate-400">TODO: Display findings for the selected pull request.</p>
      <LoadingSteps />
      <RiskScore />
      <FileHeatmap />
    </main>
  );
}
