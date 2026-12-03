import type { Report } from "../types";

export async function auditPr(url: string): Promise<Report> {
  // TODO: POST the pull request URL to /api/audit and return its report.
  void url;
  throw new Error("auditPr is not implemented yet");
}
