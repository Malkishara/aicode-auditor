import asyncio
import logging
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
_MAX_LLM_FINDINGS = 5
_LOGGER = logging.getLogger(__name__)
_reports: OrderedDict[str, Report] = OrderedDict()
_SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}
_TITLE_DEDUPE_KEYWORDS = (
    (
        "aws key",
        re.compile(
            r"(?:(?<!\w)aws(?!\w).{0,30}(?:(?:access[\s_-]+)?key|secret|credential)|"
            r"(?<!\w)(?:(?:access[\s_-]+)?key|secret|credential).{0,30}(?<!\w)aws(?!\w))",
            re.IGNORECASE,
        ),
    ),
    ("eval", re.compile(r"(?<!\w)eval(?!\w)", re.IGNORECASE)),
    (
        "hallucinated package",
        re.compile(r"(?<!\w)hallucinated[\s_-]+packages?(?!\w)", re.IGNORECASE),
    ),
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
_FUNCTION_DEFINITION_PATTERN = re.compile(
    r"^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\("
)
_MODULE_LEVEL_ASSIGNMENT_PATTERN = re.compile(r"^([A-Za-z_]\w*)\s*=(?!=)")
_SENSITIVE_LLM_TEXT_PATTERN = re.compile(
    r"\bapi[\s_-]*key\b|\bsecrets?\b|\bcredentials?\b|\bsuspicious\s+activity\b",
    re.IGNORECASE,
)
_LINE_MARKER_PATTERN = re.compile(r"(?:\b\d+\s*\||<number>)")
_CALL_EXPRESSION_PATTERN = re.compile(
    r"\b[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*\s*\([^()\n]{0,100}\)"
)
_CALL_PREFIX_PATTERN = re.compile(
    r"\b[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*\s*\("
)
_CODE_LIKE_LINE_PATTERN = re.compile(
    r"^\s*(?:```|(?:async\s+)?(?:def|class|return|if|elif|for|while|import|from|const|let|var)\b|"
    r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*\s*(?:=|\+=|-=)|"
    r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*\s*\([^)]*\)\s*;?\s*$|[{}\[\];])"
)
_DESCRIPTION_TEMPLATES = {
    "division by zero": (
        "This code divides by len(...) without checking for an empty input, "
        "which raises ZeroDivisionError."
    ),
    "path traversal": (
        "A user-supplied path is joined to a base directory without validation, "
        "allowing ../ to escape it."
    ),
    "missing validation": "Input is used without checking its type or content.",
    "password comparison": (
        "The password comparison does not use a safe verification method."
    ),
    "undefined variables": (
        "A name is used before it is defined, which can cause a runtime error."
    ),
}
_PASSWORD_COMPARISON_DESCRIPTION = (
    "The password is compared with ==, which is not constant-time and suggests "
    "plain-text storage. Use a hashed comparison such as hmac.compare_digest "
    "or a password hashing library."
)
_SUGGESTION_TEMPLATES = {
    "division by zero": "Check for an empty list before dividing.",
    "path traversal": (
        "Resolve the path and verify it stays inside the allowed directory."
    ),
    "missing validation": "Validate input type and content before using it.",
    "password comparison": (
        "Compare a securely hashed password using a constant-time verification function."
    ),
    "undefined variables": "Define the name before using it, or correct the reference.",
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


def _title_template_key(title: str) -> str | None:
    normalized_title = re.sub(r"\s+", " ", title.casefold()).strip()
    if "division by zero" in normalized_title:
        return "division by zero"
    if "path traversal" in normalized_title:
        return "path traversal"
    if (
        "missing validation" in normalized_title
        or "missing input validation" in normalized_title
    ):
        return "missing validation"
    if "password comparison" in normalized_title:
        return "password comparison"
    if "undefined variables" in normalized_title:
        return "undefined variables"
    return None


def _mostly_code(description: str) -> bool:
    lines = [line for line in description.splitlines() if line.strip()]
    if not lines:
        return False
    code_lines = sum(bool(_CODE_LIKE_LINE_PATTERN.match(line)) for line in lines)
    return code_lines >= (len(lines) + 1) // 2


def _description_template(title: str) -> str:
    key = _title_template_key(title)
    if key is not None:
        return _DESCRIPTION_TEMPLATES[key]
    return "The reported issue may affect the changed code and cause unexpected behavior."


def _first_sentence(description: str) -> str:
    normalized = description.strip()
    return re.split(r"(?<=[.!?])\s+", normalized, maxsplit=1)[0].strip()


def _retitle_from_description(description: str) -> str | None:
    normalized_description = description.casefold()
    if any(
        marker in normalized_description
        for marker in ("filename", "path", "../", "open(")
    ):
        return "Path traversal"
    if "==" in normalized_description and "password" in normalized_description:
        return "Insecure password comparison"
    return None


def _mentions_undefined_name(description: str) -> bool:
    return re.search(
        r"\b(?:undefined|missing)\s+(?:name|variable|identifier)\b|"
        r"\b(?:name|variable|identifier)\s+(?:is|was|remains|appears)?\s*"
        r"(?:undefined|missing|not\s+defined)\b",
        description,
        re.IGNORECASE,
    ) is not None


def _postprocess_llm_finding(finding: LLMFinding) -> LLMFinding | None:
    raw_description = finding.description.strip()
    original_title = finding.title.strip()
    retitled = _retitle_from_description(raw_description)
    title = retitled or original_title
    if (
        original_title.casefold() == "undefined variables"
        and not _mentions_undefined_name(raw_description)
    ):
        if retitled is None:
            return None

    finding = finding.model_copy(update={"title": title})
    description = raw_description
    if finding.title.casefold() == "insecure password comparison":
        description = _PASSWORD_COMPARISON_DESCRIPTION
    else:
        markers = _LINE_MARKER_PATTERN.findall(description)
        if len(markers) >= 3 or len(description) > 300 or _mostly_code(description):
            description = _description_template(finding.title)
        else:
            description = _first_sentence(description)

    suggestion = finding.suggestion.strip()
    if not suggestion:
        suggestion_key = _title_template_key(finding.title)
        if suggestion_key is not None:
            suggestion = _SUGGESTION_TEMPLATES[suggestion_key]

    title = finding.title.casefold()
    severity = finding.severity
    if any(
        keyword in title
        for keyword in (
            "path traversal",
            "injection",
            "authentication",
            "deserialization",
        )
    ):
        if severity not in {Severity.CRITICAL, Severity.HIGH}:
            severity = Severity.HIGH
    elif (
        "password comparison" in title
        or "division by zero" in title
        or "missing validation" in title
        or "missing input validation" in title
    ):
        if severity in {Severity.LOW, Severity.INFO}:
            severity = Severity.MEDIUM

    return finding.model_copy(
        update={
            "description": description,
            "suggestion": suggestion,
            "severity": severity,
        }
    )


def _infer_llm_line(finding: LLMFinding, pr: PullRequestData) -> int | None:
    if finding.line is not None:
        return finding.line

    changed_file = next(
        (changed_file for changed_file in pr.files if changed_file.filename == finding.file),
        None,
    )
    if changed_file is None or changed_file.patch is None:
        return None

    description_tokens = {
        token.casefold()
        for token in re.findall(
            r"[A-Za-z][A-Za-z0-9_]{2,}",
            finding.description,
        )
        if token.casefold() not in _INFERENCE_STOP_WORDS
    }
    definition_lines = {
        line_number
        for line_number, added_line in iter_added_lines(changed_file.patch)
        if (
            definition := _FUNCTION_DEFINITION_PATTERN.match(added_line)
        ) is not None
        and definition.group(1).casefold() in description_tokens
    }
    if definition_lines:
        return next(iter(definition_lines)) if len(definition_lines) == 1 else None

    tokens = {
        token.casefold()
        for token in re.findall(r"[A-Za-z][A-Za-z0-9_]{2,}", f"{finding.title} {finding.description}")
        if token.casefold() not in _INFERENCE_STOP_WORDS
    }
    added_lines = list(iter_added_lines(changed_file.patch))
    finding_text = f"{finding.title} {finding.description} {finding.suggestion}"
    call_expressions = list(_CALL_EXPRESSION_PATTERN.finditer(finding_text))
    code_snippets = {
        re.sub(r"\s+", "", expression.group()).casefold()
        for expression in call_expressions
    }
    complete_call_starts = {expression.start() for expression in call_expressions}
    code_snippets.update(
        re.sub(r"\s+", "", expression.group()).casefold()
        for expression in _CALL_PREFIX_PATTERN.finditer(finding_text)
        if expression.start() not in complete_call_starts
    )
    snippet_matches = {
        line_number
        for line_number, added_line in added_lines
        if any(
            snippet in re.sub(r"\s+", "", added_line).casefold()
            for snippet in code_snippets
        )
    }
    if snippet_matches:
        return next(iter(snippet_matches)) if len(snippet_matches) == 1 else None
    if not tokens:
        return None

    matching_lines = {
        line_number
        for line_number, added_line in added_lines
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
) -> Finding | None:
    line = _infer_llm_line(finding, pr)
    finding = _postprocess_llm_finding(finding)
    if finding is None:
        return None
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


def _normalized_finding_title(title: str) -> str:
    return re.sub(r"[\W_]+", " ", title.casefold()).strip()


def _same_llm_finding(first: Finding, second: Finding) -> bool:
    same_known_line = (
        first.file == second.file
        and first.line is not None
        and second.line is not None
        and first.line == second.line
    )
    first_title = _normalized_finding_title(first.title)
    same_title = bool(first_title) and first_title == _normalized_finding_title(
        second.title
    )
    return same_known_line or same_title


def _dedupe_llm_findings_against_each_other(
    llm_findings: list[Finding],
) -> tuple[list[Finding], int]:
    parents = list(range(len(llm_findings)))

    def find_root(index: int) -> int:
        while parents[index] != index:
            parents[index] = parents[parents[index]]
            index = parents[index]
        return index

    for first_index, first in enumerate(llm_findings):
        for second_index in range(first_index + 1, len(llm_findings)):
            if _same_llm_finding(first, llm_findings[second_index]):
                first_root = find_root(first_index)
                second_root = find_root(second_index)
                if first_root != second_root:
                    parents[second_root] = first_root

    winners: dict[int, int] = {}
    for index, finding in enumerate(llm_findings):
        root = find_root(index)
        winner_index = winners.get(root)
        if (
            winner_index is None
            or (finding.confidence or 0.0)
            > (llm_findings[winner_index].confidence or 0.0)
        ):
            winners[root] = index

    kept = [
        finding
        for index, finding in enumerate(llm_findings)
        if winners[find_root(index)] == index
    ]
    return kept, len(llm_findings) - len(kept)


def _llm_finding_drop_reason(
    finding: LLMFinding,
    pr: PullRequestData,
) -> str | None:
    if _SENSITIVE_LLM_TEXT_PATTERN.search(
        f"{finding.title} {finding.description}"
    ):
        return "sensitive_or_suspicious"

    if finding.title.strip().casefold() != "undefined variables":
        return None

    changed_file = next(
        (item for item in pr.files if item.filename == finding.file),
        None,
    )
    if changed_file is None or changed_file.patch is None:
        return None

    module_variables = {
        match.group(1)
        for _, added_line in iter_added_lines(changed_file.patch)
        if (match := _MODULE_LEVEL_ASSIGNMENT_PATTERN.match(added_line)) is not None
    }
    mentioned_names = set(
        re.findall(r"\b[A-Za-z_]\w*\b", finding.description)
    )
    if module_variables.intersection(mentioned_names):
        return "module_level_variable"
    return None


def _sort_llm_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda finding: (
            _SEVERITY_ORDER[finding.severity],
            -(finding.confidence or 0.0),
            finding.file,
        ),
    )


def _limit_llm_findings(findings: list[Finding]) -> tuple[list[Finding], int]:
    sorted_findings = _sort_llm_findings(findings)
    return sorted_findings[:_MAX_LLM_FINDINGS], max(
        0, len(sorted_findings) - _MAX_LLM_FINDINGS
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
    llm_findings_kept = 0
    llm_findings_dropped_by_reason: dict[str, int] = {}
    if use_llm:
        started = time.perf_counter()
        try:
            review = await review_pr(pr)
            llm_duration = time.perf_counter() - started
            usage = review.token_usage or {}
            input_tokens = int(usage.get("input_tokens", 0))
            output_tokens = int(usage.get("output_tokens", 0))
            llm_summary = review.summary
            llm_findings_dropped_by_reason.update(
                review.findings_dropped_by_reason
            )
            converted_findings: list[Finding] = []
            invalid_title_dropped = 0
            suppressed_dropped_by_reason: dict[str, int] = {}
            for index, llm_finding in enumerate(review.findings):
                drop_reason = _llm_finding_drop_reason(llm_finding, pr)
                if drop_reason is not None:
                    suppressed_dropped_by_reason[drop_reason] = (
                        suppressed_dropped_by_reason.get(drop_reason, 0) + 1
                    )
                    continue
                converted = _llm_finding(llm_finding, index, pr)
                if converted is None:
                    invalid_title_dropped += 1
                else:
                    converted_findings.append(converted)
            for reason, count in suppressed_dropped_by_reason.items():
                llm_findings_dropped_by_reason[reason] = (
                    llm_findings_dropped_by_reason.get(reason, 0) + count
                )
            if invalid_title_dropped:
                llm_findings_dropped_by_reason["invalid_title"] = (
                    llm_findings_dropped_by_reason.get("invalid_title", 0)
                    + invalid_title_dropped
                )
            _LOGGER.debug(
                "LLM finding filters dropped invalid_title=%d",
                invalid_title_dropped,
            )
            for reason, count in suppressed_dropped_by_reason.items():
                _LOGGER.debug(
                    "LLM finding filters dropped %s=%d",
                    reason,
                    count,
                )
            non_test_findings = [
                finding
                for finding in converted_findings
                if not is_test_path(finding.file)
            ]
            test_file_dropped = len(converted_findings) - len(non_test_findings)
            if test_file_dropped:
                llm_findings_dropped_by_reason["test_file"] = test_file_dropped
            _LOGGER.debug(
                "LLM finding filters dropped test_file=%d",
                test_file_dropped,
            )
            rule_duplicate_count = 0
            llm_findings, rule_duplicate_count = _dedupe_llm_findings(
                rule_findings,
                non_test_findings,
            )
            llm_findings, llm_duplicate_count = (
                _dedupe_llm_findings_against_each_other(llm_findings)
            )
            duplicates_dropped = rule_duplicate_count + llm_duplicate_count
            if duplicates_dropped:
                llm_findings_dropped_by_reason["dedupe"] = (
                    llm_findings_dropped_by_reason.get("dedupe", 0)
                    + duplicates_dropped
                )
            _LOGGER.debug(
                "LLM finding filters dropped dedupe=%d",
                duplicates_dropped,
            )
            llm_findings, limit_dropped = _limit_llm_findings(llm_findings)
            if limit_dropped:
                llm_findings_dropped_by_reason["limit"] = (
                    llm_findings_dropped_by_reason.get("limit", 0)
                    + limit_dropped
                )
            _LOGGER.debug(
                "LLM finding filters dropped limit=%d",
                limit_dropped,
            )
            llm_findings_kept = len(llm_findings)
            findings.extend(llm_findings)
        except Exception as exc:
            llm_duration = time.perf_counter() - started
            llm_error = str(exc) or type(exc).__name__

    ordered_findings: list[Finding] = []
    for severity in _SEVERITY_ORDER:
        same_severity = [
            finding for finding in findings if finding.severity == severity
        ]
        ordered_findings.extend(
            sorted(
                (finding for finding in same_severity if finding.source == "rule"),
                key=lambda finding: finding.file,
            )
        )
        ordered_findings.extend(
            _sort_llm_findings(
                [
                    finding
                    for finding in same_severity
                    if finding.source == "llm"
                ]
            )
        )
    findings = ordered_findings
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
        llm_findings_kept=llm_findings_kept,
        llm_findings_dropped=sum(llm_findings_dropped_by_reason.values()),
        llm_findings_dropped_by_reason=llm_findings_dropped_by_reason,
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
