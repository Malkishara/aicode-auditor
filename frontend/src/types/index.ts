export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type RiskLevel = Exclude<Severity, "info">;

export interface Finding {
  id: string;
  category:
    | "secret"
    | "package"
    | "pattern"
    | "security"
    | "hallucination"
    | "error_handling"
    | "logic"
    | "deprecated_api"
    | "maintainability";
  severity: Severity;
  title: string;
  description: string;
  file: string;
  line: number | null;
  snippet: string | null;
  suggestion: string | null;
  source: "rule" | "llm";
  confidence: number | null;
}

export interface FileRisk {
  file: string;
  score: number;
  level: RiskLevel;
  finding_count: number;
  is_test_file: boolean;
}

export interface ReportStats {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  duplicates_dropped: number;
  llm_findings_kept: number;
  llm_findings_dropped: number;
  llm_findings_dropped_by_reason: Record<string, number>;
  files_analyzed: number;
  files_analyzed_by_rules: number;
  files_skipped: Array<{
    file: string;
    reason: string;
  }>;
  languages_covered: string[];
  truncated: boolean;
}

export interface LLMMetadata {
  enabled: boolean;
  provider: string | null;
  model: string | null;
  input_tokens: number;
  output_tokens: number;
  duration_seconds: number;
  error: string | null;
}

export interface Report {
  id: string;
  pr_url: string;
  pr_title: string;
  pr_author: string;
  created_at: string;
  risk_score: number;
  risk_level: RiskLevel;
  summary: string;
  findings: Finding[];
  file_risks: FileRisk[];
  stats: ReportStats;
  llm: LLMMetadata;
}
