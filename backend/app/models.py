from datetime import datetime
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Finding(BaseModel):
    id: str
    category: Literal[
        "secret",
        "package",
        "pattern",
        "security",
        "hallucination",
        "error_handling",
        "logic",
        "deprecated_api",
        "maintainability",
    ]
    severity: Severity
    title: str
    description: str
    file: str
    line: int | None = None
    snippet: str | None = None
    suggestion: str | None = None
    source: Literal["rule", "llm"] = "rule"
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)


class FileRisk(BaseModel):
    file: str
    score: int = Field(ge=0, le=100)
    level: Literal["low", "medium", "high", "critical"]
    finding_count: int = Field(ge=0)
    is_test_file: bool


class SkippedFile(BaseModel):
    file: str
    reason: str


class ReportStats(BaseModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0
    duplicates_dropped: int = Field(default=0, ge=0)
    llm_findings_kept: int = Field(default=0, ge=0)
    llm_findings_dropped: int = Field(default=0, ge=0)
    llm_findings_dropped_by_reason: dict[str, int] = Field(default_factory=dict)
    files_analyzed: int = Field(ge=0)
    files_analyzed_by_rules: int = Field(default=0, ge=0)
    files_skipped: list[SkippedFile] = Field(default_factory=list)
    languages_covered: list[str] = Field(default_factory=list)
    truncated: bool


class LLMMetadata(BaseModel):
    enabled: bool
    provider: str | None
    model: str | None
    input_tokens: int = Field(ge=0)
    output_tokens: int = Field(ge=0)
    duration_seconds: float = Field(ge=0)
    error: str | None = None


class Report(BaseModel):
    id: str
    pr_url: str
    pr_title: str
    pr_author: str
    created_at: datetime
    risk_score: int = Field(ge=0, le=100)
    risk_level: Literal["low", "medium", "high", "critical"]
    summary: str
    findings: list[Finding] = Field(default_factory=list)
    file_risks: list[FileRisk] = Field(default_factory=list)
    stats: ReportStats
    llm: LLMMetadata


class AuditRequest(BaseModel):
    pr_url: str
    use_llm: bool = True


class ChangedFile(BaseModel):
    filename: str
    status: str
    additions: int
    deletions: int
    patch: str | None = None


class PullRequestData(BaseModel):
    title: str
    description: str | None = None
    author: str
    base_branch: str
    head_branch: str
    files: list[ChangedFile] = Field(default_factory=list)
    truncated: bool = False
