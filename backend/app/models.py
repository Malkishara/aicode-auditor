from enum import Enum

from pydantic import BaseModel, Field, HttpUrl


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Finding(BaseModel):
    id: str
    severity: Severity
    title: str
    file_path: str
    line: int | None = None
    explanation: str
    suggested_fix: str


class FileRisk(BaseModel):
    file_path: str
    risk_score: int
    findings: list[Finding] = []


class Report(BaseModel):
    repository: str
    pull_request_url: str
    risk_score: int
    findings: list[Finding] = []
    files: list[FileRisk] = []


class AuditRequest(BaseModel):
    url: HttpUrl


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
