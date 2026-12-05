import asyncio
import time
import uuid
from collections import OrderedDict
from datetime import datetime, timezone

from app import config
from app.checks.packages import check_packages
from app.checks.patterns import check_patterns
from app.checks.secrets import check_secrets
from app.github.fetch_pr import fetch_pr
from app.github.parse_pr_url import parse_pr_url
from app.llm.client import review_pr
from app.llm.schema import LLMFinding
from app.models import (
    Finding,
    LLMMetadata,
    PullRequestData,
    Report,
    ReportStats,
    Severity,
)
from app.services.scoring import score_files, score_report

_MAX_REPORTS = 100
_reports: OrderedDict[str, Report] = OrderedDict()
_SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


def get_report(report_id: str) -> Report | None:
    return _reports.get(report_id)


def _store_report(report: Report) -> None:
    _reports[report.id] = report
    _reports.move_to_end(report.id)
    while len(_reports) > _MAX_REPORTS:
        _reports.popitem(last=False)


def _generated_summary(findings: list[Finding]) -> str:
    if not findings:
        return "No issues found."
    counts = {
        severity: sum(finding.severity == severity for finding in findings)
        for severity in Severity
    }
    breakdown = ", ".join(
        f"{count} {severity.value}"
        for severity, count in counts.items()
        if count
    )
    return f"{len(findings)} issues found: {breakdown}"


def _llm_finding(finding: LLMFinding, index: int) -> Finding:
    return Finding(
        id=f"llm:{index}:{finding.file}:{finding.line or 0}",
        category=finding.category,
        severity=finding.severity,
        title=finding.title,
        description=finding.description,
        file=finding.file,
        line=finding.line,
        suggestion=finding.suggestion,
        source="llm",
        confidence=finding.confidence,
    )


async def run_audit(pr_url: str, use_llm: bool = True) -> Report:
    owner, repo, number = parse_pr_url(pr_url)
    pr: PullRequestData = await fetch_pr(owner, repo, number)

    secrets, patterns, packages = await asyncio.gather(
        asyncio.to_thread(check_secrets, pr.files),
        asyncio.to_thread(check_patterns, pr.files),
        check_packages(pr.files),
    )
    rule_findings = [*secrets, *patterns, *packages]
    findings = list(rule_findings)

    provider = config.settings.llm_provider
    model = (
        config.settings.anthropic_model
        if provider == "anthropic"
        else config.settings.ollama_model
    )
    input_tokens = 0
    output_tokens = 0
    llm_error: str | None = None
    llm_summary: str | None = None
    llm_duration = 0.0
    if use_llm:
        started = time.perf_counter()
        try:
            review = await review_pr(pr, rule_findings)
            llm_duration = time.perf_counter() - started
            usage = review.token_usage or {}
            input_tokens = int(usage.get("input_tokens", 0))
            output_tokens = int(usage.get("output_tokens", 0))
            llm_summary = review.summary
            findings.extend(
                _llm_finding(finding, index)
                for index, finding in enumerate(review.findings)
            )
        except Exception as exc:
            llm_duration = time.perf_counter() - started
            llm_error = str(exc) or type(exc).__name__

    findings.sort(key=lambda finding: (_SEVERITY_ORDER[finding.severity], finding.file))
    file_risks = score_files(findings)
    risk_score, risk_level = score_report(file_risks)
    summary = llm_summary or _generated_summary(findings)
    if llm_error is not None:
        summary = f"AI review was unavailable. {_generated_summary(findings)}"

    stats = ReportStats(
        **{
            severity.value: sum(finding.severity == severity for finding in findings)
            for severity in Severity
        },
        files_analyzed=len(pr.files),
        truncated=pr.truncated,
    )
    report = Report(
        id=uuid.uuid4().hex,
        pr_url=pr_url,
        pr_title=pr.title,
        pr_author=pr.author,
        created_at=datetime.now(timezone.utc),
        risk_score=risk_score,
        risk_level=risk_level,
        summary=summary,
        findings=findings,
        file_risks=file_risks,
        stats=stats,
        llm=LLMMetadata(
            provider=provider,
            model=model,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            duration_seconds=llm_duration,
            error=llm_error,
        ),
    )
    _store_report(report)
    return report
