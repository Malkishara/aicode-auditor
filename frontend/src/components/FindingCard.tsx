import type { Finding } from "../types";

type FindingCardProps = {
  finding: Finding;
};

export default function FindingCard({ finding }: FindingCardProps) {
  return (
    <article className="rounded-xl border border-slate-700 bg-slate-800/40 p-5">
      <h3 className="font-semibold text-white">{finding.title}</h3>
      <p className="mt-2 text-sm text-slate-300">TODO: Show explanation, line, and suggested fix.</p>
    </article>
  );
}
