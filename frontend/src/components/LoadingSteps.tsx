import { useEffect, useState } from "react";

const steps = [
  "Fetching pull request",
  "Checking packages",
  "Scanning for secrets and risky patterns",
  "AI review",
];

type LoadingStepsProps = {
  complete?: boolean;
};

export default function LoadingSteps({ complete = false }: LoadingStepsProps) {
  const [activeStep, setActiveStep] = useState(0);

  useEffect(() => {
    if (complete) {
      setActiveStep(steps.length);
      return;
    }
    const timer = window.setInterval(() => {
      setActiveStep((current) => Math.min(current + 1, steps.length - 1));
    }, 1700);
    return () => window.clearInterval(timer);
  }, [complete]);

  return (
    <ol aria-label="Audit progress" className="mt-7 space-y-3 text-left">
      {steps.map((step, index) => {
        const done = complete || index < activeStep;
        const active = !complete && index === activeStep;
        return (
          <li className="flex items-center gap-3 text-sm" key={step}>
            <span
              aria-hidden="true"
              className={`flex h-6 w-6 shrink-0 items-center justify-center rounded-full ${
                done
                  ? "bg-emerald-400/15 text-emerald-300"
                  : active
                    ? "bg-cyan-400/15 text-cyan-300"
                    : "bg-slate-800 text-slate-500"
              }`}
            >
              {done ? (
                <svg viewBox="0 0 20 20" fill="none" className="h-4 w-4">
                  <path
                    d="m5 10 3.2 3.2L15.5 6"
                    stroke="currentColor"
                    strokeWidth="1.8"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                  />
                </svg>
              ) : active ? (
                <span className="h-3 w-3 animate-spin rounded-full border-2 border-current border-t-transparent" />
              ) : (
                <span className="h-1.5 w-1.5 rounded-full bg-current" />
              )}
            </span>
            <span className={done || active ? "text-slate-200" : "text-slate-500"}>
              {step}
            </span>
          </li>
        );
      })}
    </ol>
  );
}
