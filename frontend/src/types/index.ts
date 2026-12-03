export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface Finding {
  id: string;
  severity: Severity;
  title: string;
  file_path: string;
  line: number | null;
  explanation: string;
  suggested_fix: string;
}

export interface FileRisk {
  file_path: string;
  risk_score: number;
  findings: Finding[];
}

export interface Report {
  repository: string;
  pull_request_url: string;
  risk_score: number;
  findings: Finding[];
  files: FileRisk[];
}
