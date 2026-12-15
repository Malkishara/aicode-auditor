import asyncio
import re
import time
import uuid
from collections import OrderedDict
from datetime import datetime, timezone

from app import config
from app.checks.coverage import coverage_for_files, is_binary_file, is_lockfile
from app.checks.diff_utils import iter_added_lines
from app.checks.path_utils import is_test_path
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
_TITLE_DEDUPE_KEYWORDS = (
    ("aws", re.compile(r"(?<!\w)aws(?!\w)", re.IGNORECASE)),
    ("eval", re.compile(r"(?<!\w)eval(?!\w)", re.IGNORECASE)),
    (
        "hallucinated package",
        re.compile(r"(?<!\w)hallucinated[\s_-]+packages?(?!\w)", re.IGNORECASE),
    ),
    ("secret", re.compile(r"(?<!\w)secrets?(?!\w)", re.IGNORECASE)),
    ("api key", re.compile(r"(?<!\w)api[\s_-]+keys?(?!\w)", re.IGNORECASE)),
)
_INFERENCE_STOP_WORDS = {
    "added",
    "allows",
    "avoid",
    "because",
    "could",
    "direct",
    "does",
    "ensure",
    "found",
    "issue",
    "may",
    "might",
    "need",
    "possible",
    "potential",
    "risk",
    "risky",
    "should",
    "suggest",
    "this",
    "unsafe",
    "using",
    "value",
    "vulnerability",
    "vulnerable",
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
        return "No issues found"
    breakdown = ", ".join(
        f"{count} {severity.value}"
        for severity in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM)
        if (count := sum(finding.severity == severity for finding in findings))
    )
    summary = f"{len(findings)} issues found"
    return f"{summary}: {breakdown}" if breakdown else summary


def _summary_or_fallback(summary: str | None, findings: list[Finding]) -> str:
    candidate = (summary or "").strip()
    if len(candidate) < 40 or any(
        candidate.casefold() in finding.title.casefold() for finding in findings
    ):
        return _generated_summary(findings)
    return candidate


def _infer_llm_line(finding: LLMFinding, pr: PullRequestData) -> int | None:
    if finding.line is not None:
        return finding.line

    changed_file = next(
        (changed_file for changed_file in pr.files if changed_file.filename == finding.file),
        None,
    )
    if changed_file is None or changed_file.patch is None:
        return None

    tokens = {
        token.casefold()
        for token in re.findall(r"[A-Za-z][A-Za-z0-9_]{2,}", f"{finding.title} {finding.description}")
        if token.casefold() not in _INFERENCE_STOP_WORDS
    }
    if not tokens:
        return None

    matching_lines = {
        line_number
        for line_number, added_line in iter_added_lines(changed_file.patch)
        if any(
            re.search(
                rf"(?<![A-Za-z0-9]){re.escape(token)}(?![A-Za-z0-9])",
                added_line,
                re.IGNORECASE,
            )
            for token in tokens
        )
    }
    return next(iter(matching_lines)) if len(matching_lines) == 1 else None


def _llm_finding(
    finding: LLMFinding,
    index: int,
    pr: PullRequestData,
) -> Finding:
    line = _infer_llm_line(finding, pr)
    return Finding(
        id=f"llm:{index}:{finding.file}:{line or 0}",
        category=finding.category,
        severity=finding.severity,
        title=finding.title,
        description=finding.description,
        file=finding.file,
        line=line,
        suggestion=finding.suggestion,
        source="llm",
        confidence=finding.confidence,
    )


def _is_duplicate_llm_finding(
    llm_finding: Finding,
    rule_findings: list[Finding],
) -> bool:
    for rule_finding in rule_findings:
        if llm_finding.file != rule_finding.file:
            continue
        if (
            llm_finding.line is not None
            and rule_finding.line is not None
            and llm_finding.line == rule_finding.line
        ):
            return True

        for _, pattern in _TITLE_DEDUPE_KEYWORDS:
            if pattern.search(llm_finding.title) and pattern.search(rule_finding.title):
                return True
    return False


def _dedupe_llm_findings(
    rule_findings: list[Finding],
    llm_findings: list[Finding],
) -> tuple[list[Finding], int]:
    unique_findings: list[Finding] = []
    dropped_count = 0
    for finding in llm_findings:
        if _is_duplicate_llm_finding(finding, rule_findings):
            dropped_count += 1
        else:
            unique_findings.append(finding)
    return unique_findings, dropped_count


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

    provider: str | None = None
    model: str | None = None
    if use_llm:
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
    duplicates_dropped = 0
    if use_llm:
        started = time.perf_counter()
        try:
            review = await review_pr(pr, rule_findings)
            llm_duration = time.perf_counter() - started
            usage = review.token_usage or {}
            input_tokens = int(usage.get("input_tokens", 0))
            output_tokens = int(usage.get("output_tokens", 0))
            llm_summary = review.summary
            converted_findings = [
                _llm_finding(finding, index, pr)
                for index, finding in enumerate(review.findings)
            ]
            located_non_test_findings = [
                finding
                for finding in converted_findings
                if finding.line is not None and not is_test_path(finding.file)
            ]
            llm_findings, duplicates_dropped = _dedupe_llm_findings(
                rule_findings,
                located_non_test_findings,
            )
            findings.extend(llm_findings)
        except Exception as exc:
            llm_duration = time.perf_counter() - started
            llm_error = str(exc) or type(exc).__name__

    findings.sort(key=lambda finding: (_SEVERITY_ORDER[finding.severity], finding.file))
    file_risks = score_files(findings)
    risk_score, risk_level = score_report(file_risks)
    summary = _summary_or_fallback(llm_summary, findings)
    files_analyzed_by_rules, files_skipped, languages_covered = coverage_for_files(
        pr.files
    )

    stats = ReportStats(
        **{
            severity.value: sum(finding.severity == severity for finding in findings)
            for severity in Severity
        },
        duplicates_dropped=duplicates_dropped,
        files_analyzed=sum(
            bool(changed_file.patch)
            and not is_lockfile(changed_file.filename)
            and not is_binary_file(changed_file.filename)
            for changed_file in pr.files
        ),
        files_analyzed_by_rules=files_analyzed_by_rules,
        files_skipped=files_skipped,
        languages_covered=languages_covered,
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
            enabled=use_llm,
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
