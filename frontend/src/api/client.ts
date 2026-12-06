import type { Report } from "../types";

const API_BASE_URL = (
  import.meta.env.VITE_API_URL ?? "http://127.0.0.1:8000"
).replace(/\/+$/, "");

async function requestReport(url: string, init?: RequestInit): Promise<Report> {
  const response = await fetch(url, init);
  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    try {
      const body: unknown = await response.json();
      if (
        typeof body === "object" &&
        body !== null &&
        "error" in body &&
        typeof body.error === "string"
      ) {
        message = body.error;
      }
    } catch {
      // Keep the useful HTTP status message when the server sends no JSON.
    }
    throw new Error(message);
  }
  return (await response.json()) as Report;
}

export function auditPr(prUrl: string, useLlm: boolean): Promise<Report> {
  return requestReport(`${API_BASE_URL}/api/audit`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ pr_url: prUrl, use_llm: useLlm }),
  });
}

export function getReport(id: string): Promise<Report> {
  return requestReport(`${API_BASE_URL}/api/report/${encodeURIComponent(id)}`);
}
