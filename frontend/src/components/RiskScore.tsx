import { useEffect, useState } from "react";
import type { RiskLevel } from "../types";

type RiskScoreProps = {
  score: number;
  level: RiskLevel;
};

const levelStyles: Record<RiskLevel, { stroke: string; text: string }> = {
  critical: { stroke: "#ef4444", text: "text-red-400" },
  high: { stroke: "#f97316", text: "text-orange-400" },
  medium: { stroke: "#eab308", text: "text-yellow-300" },
  low: { stroke: "#0ea5e9", text: "text-sky-400" },
};

export default function RiskScore({ score, level }: RiskScoreProps) {
  const [animatedScore, setAnimatedScore] = useState(0);
  const radius = 52;
  const circumference = 2 * Math.PI * radius;
  const normalizedScore = Math.min(100, Math.max(0, score));

  useEffect(() => {
    const frame = window.requestAnimationFrame(() => setAnimatedScore(normalizedScore));
    return () => window.cancelAnimationFrame(frame);
  }, [normalizedScore]);

  return (
    <section
      aria-label={`Overall risk score: ${score} out of 100, ${level} risk`}
      className="flex flex-col items-center rounded-2xl border border-slate-800 bg-slate-900 p-6 shadow-lg shadow-black/10"
    >
      <h2 className="self-start text-sm font-medium text-slate-300">Overall risk</h2>
      <div className="relative mt-3 h-36 w-36">
        <svg aria-hidden="true" className="-rotate-90" viewBox="0 0 120 120">
          <circle
            cx="60"
            cy="60"
            r={radius}
            fill="none"
            stroke="#1e293b"
            strokeWidth="9"
          />
          <circle
            cx="60"
            cy="60"
            r={radius}
            fill="none"
            stroke={levelStyles[level].stroke}
            strokeWidth="9"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={circumference * (1 - animatedScore / 100)}
            className="transition-[stroke-dashoffset] duration-1000 ease-out"
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="text-4xl font-semibold tracking-tight text-white">
            {Math.round(animatedScore)}
          </span>
          <span className="mt-0.5 text-xs text-slate-500">out of 100</span>
        </div>
      </div>
      <p className={`mt-1 text-sm font-semibold capitalize ${levelStyles[level].text}`}>
        {level} risk
      </p>
    </section>
  );
}
