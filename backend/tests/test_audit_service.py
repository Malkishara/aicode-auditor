import pytest

import app.services.audit_service as audit_service
from app.llm.schema import LLMFinding, LLMReview
from app.models import ChangedFile, Finding, PullRequestData, Severity


def _pr() -> PullRequestData:
    return PullRequestData(
        title="Add feature",
        author="contributor",
        base_branch="main",
        head_branch="feature",
        files=[
            ChangedFile(
                filename="src/app.py",
                status="modified",
                additions=1,
                deletions=0,
                patch="+value = 1",
            )
        ],
    )


def _finding(
    file: str = "src/app.py",
    *,
    line: int | None = None,
    title: str = "Unsafe pattern",
    severity: Severity = Severity.HIGH,
    source: str = "rule",
) -> Finding:
    return Finding(
        id="rule-1",
        category="pattern",
        severity=severity,
        title=title,
        description="A risky pattern was added.",
        file=file,
        line=line,
        source=source,
    )


def _llm_finding(
    *,
    file: str = "src/app.py",
    line: int | None = None,
    title: str = "Logic flaw",
    description: str = "A logic flaw exists.",
    severity: Severity = Severity.HIGH,
) -> LLMFinding:
    return LLMFinding(
        file=file,
        line=line,
        category="logic",
        severity=severity,
        title=title,
        description=description,
        suggestion="Fix it.",
        confidence=0.8,
    )


@pytest.fixture(autouse=True)
def clear_report_store() -> None:
    audit_service._reports.clear()


@pytest.mark.asyncio
async def test_run_audit_completes_flow_and_merges_sorted_findings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(audit_service, "fetch_pr", lambda *args: _async_value(_pr()))
    monkeypatch.setattr(
        audit_service,
        "check_secrets",
        lambda files: [_finding(title="AWS secret detected")],
    )
    monkeypatch.setattr(audit_service, "check_patterns", lambda files: [])
    monkeypatch.setattr(
        audit_service,
        "check_packages",
        lambda files: _async_value([_finding("src/z.py")]),
    )

    async def review(pr: PullRequestData, rules: list[Finding]) -> LLMReview:
        assert len(rules) == 2
        result = LLMReview(
            summary="AI found a critical issue.",
            findings=[
                LLMFinding(
                    file="src/app.py",
                    line=1,
                    category="logic",
                    severity=Severity.CRITICAL,
                    title="Logic flaw",
                    description="A logic flaw exists.",
                    suggestion="Fix it.",
                    confidence=0.8,
                ),
                LLMFinding(
                    file="src/app.py",
                    line=1,
                    category="security",
                    severity=Severity.HIGH,
                    title="AWS secret exposure",
                    description="An AWS secret may be exposed.",
                    suggestion="Remove the secret.",
                    confidence=0.9,
                ),
            ],
        )
        result._token_usage = {"input_tokens": 12, "output_tokens": 7}
        return result

    monkeypatch.setattr(audit_service, "review_pr", review)

    report = await audit_service.run_audit(
        "https://github.com/acme/widget/pull/42"
    )

    assert report.pr_title == "Add feature"
    assert report.summary == "3 issues found: 1 critical, 2 high"
    assert [finding.severity for finding in report.findings] == [
        Severity.CRITICAL,
        Severity.HIGH,
        Severity.HIGH,
    ]
    assert report.findings[0].source == "llm"
    assert report.findings[0].confidence == 0.8
    assert report.stats.duplicates_dropped == 1
    assert report.llm.enabled is True
    assert report.llm.provider is not None
    assert report.llm.model is not None
    assert report.llm.input_tokens == 12
    assert report.llm.output_tokens == 7
    assert audit_service.get_report(report.id) == report


@pytest.mark.asyncio
async def test_llm_failure_still_returns_rule_report(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(audit_service, "fetch_pr", lambda *args: _async_value(_pr()))
    monkeypatch.setattr(audit_service, "check_secrets", lambda files: [_finding()])
    monkeypatch.setattr(audit_service, "check_patterns", lambda files: [])
    monkeypatch.setattr(audit_service, "check_packages", lambda files: _async_value([]))

    async def fail_review(*args: object) -> LLMReview:
        raise RuntimeError("model unavailable")

    monkeypatch.setattr(audit_service, "review_pr", fail_review)

    report = await audit_service.run_audit(
        "https://github.com/acme/widget/pull/42"
    )

    assert len(report.findings) == 1
    assert report.llm.enabled is True
    assert report.llm.provider is not None
    assert report.llm.model is not None
    assert report.llm.error == "model unavailable"
    assert report.summary == "1 issues found: 1 high"


@pytest.mark.asyncio
async def test_use_llm_false_skips_review(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(audit_service, "fetch_pr", lambda *args: _async_value(_pr()))
    monkeypatch.setattr(audit_service, "check_secrets", lambda files: [])
    monkeypatch.setattr(audit_service, "check_patterns", lambda files: [])
    monkeypatch.setattr(audit_service, "check_packages", lambda files: _async_value([]))

    async def unexpected_review(*args: object) -> LLMReview:
        raise AssertionError("review_pr should not be called")

    monkeypatch.setattr(audit_service, "review_pr", unexpected_review)

    report = await audit_service.run_audit(
        "https://github.com/acme/widget/pull/42",
        use_llm=False,
    )

    assert report.summary == "No issues found"
    assert report.llm.enabled is False
    assert report.llm.provider is None
    assert report.llm.model is None
    assert report.llm.error is None
    assert report.llm.input_tokens == 0


@pytest.mark.asyncio
async def test_report_includes_rule_coverage_and_skipped_files(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pr = _pr()
    pr.files.extend(
        [
            ChangedFile(
                filename="src/tool.go",
                status="modified",
                additions=1,
                deletions=0,
                patch="@@ -0,0 +1 @@\n+package tool\n",
            ),
            ChangedFile(
                filename="package-lock.json",
                status="modified",
                additions=1,
                deletions=0,
                patch=None,
            ),
            ChangedFile(
                filename="assets/logo.png",
                status="modified",
                additions=1,
                deletions=0,
                patch=None,
            ),
        ]
    )
    monkeypatch.setattr(audit_service, "fetch_pr", lambda *args: _async_value(pr))
    monkeypatch.setattr(audit_service, "check_secrets", lambda files: [])
    monkeypatch.setattr(audit_service, "check_patterns", lambda files: [])
    monkeypatch.setattr(audit_service, "check_packages", lambda files: _async_value([]))

    report = await audit_service.run_audit(
        "https://github.com/acme/widget/pull/42",
        use_llm=False,
    )

    assert report.stats.files_analyzed == 2
    assert report.stats.files_analyzed_by_rules == 1
    assert report.stats.languages_covered == ["Python"]
    assert [
        (file.file, file.reason) for file in report.stats.files_skipped
    ] == [
        ("src/tool.go", "language not supported by rule checks"),
        ("package-lock.json", "lockfile"),
        ("assets/logo.png", "binary file"),
    ]


@pytest.mark.asyncio
async def test_unlocated_and_test_file_llm_findings_are_dropped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pr = _pr()
    pr.files.append(
        ChangedFile(
            filename="tests/test_app.py",
            status="modified",
            additions=1,
            deletions=0,
            patch="@@ -0,0 +1 @@\n+test_call()\n",
        )
    )
    monkeypatch.setattr(audit_service, "fetch_pr", lambda *args: _async_value(pr))
    monkeypatch.setattr(audit_service, "check_secrets", lambda files: [])
    monkeypatch.setattr(audit_service, "check_patterns", lambda files: [])
    monkeypatch.setattr(audit_service, "check_packages", lambda files: _async_value([]))

    async def review(pr: PullRequestData, rules: list[Finding]) -> LLMReview:
        return LLMReview(
            summary="Review complete with findings that are filtered before reporting.",
            findings=[
                LLMFinding(
                    file="src/app.py",
                    category="logic",
                    severity=Severity.HIGH,
                    title="Missing authorization",
                    description="The endpoint has no access control.",
                    suggestion="Add authorization.",
                    confidence=0.9,
                ),
                LLMFinding(
                    file="tests/test_app.py",
                    line=1,
                    category="logic",
                    severity=Severity.HIGH,
                    title="Test concern",
                    description="A test concern.",
                    suggestion="Update the test.",
                    confidence=0.9,
                ),
            ],
        )

    monkeypatch.setattr(audit_service, "review_pr", review)

    report = await audit_service.run_audit(
        "https://github.com/acme/widget/pull/42"
    )

    assert report.findings == []


def test_dedupe_llm_findings_by_line_or_matching_title_keywords() -> None:
    rules = [
        _finding(line=12, title="Unsafe pattern"),
        _finding(file="src/keys.py", title="Hard-coded AWS secret"),
    ]
    llm_findings = [
        _finding(line=12, title="Unrelated issue", source="llm"),
        _finding(file="src/keys.py", title="AWS key may expose credentials", source="llm"),
        _finding(file="src/other.py", title="Hard-coded AWS secret", source="llm"),
        _finding(line=13, title="Potential logic flaw", source="llm"),
    ]

    kept, dropped_count = audit_service._dedupe_llm_findings(rules, llm_findings)

    assert dropped_count == 2
    assert [finding.title for finding in kept] == [
        "Hard-coded AWS secret",
        "Potential logic flaw",
    ]


def test_infer_llm_line_from_a_unique_added_line() -> None:
    pr = _pr()
    pr.files[0].patch = (
        "@@ -0,0 +1,3 @@\n"
        "+import os\n"
        "+api_key = AWS_SECRET_ACCESS_KEY\n"
        "+print('ready')\n"
    )
    finding = _llm_finding(
        title="AWS secret exposed",
        description="A credential is assigned directly from an environment variable.",
    )

    assert audit_service._infer_llm_line(finding, pr) == 2


def test_infer_llm_line_leaves_missing_or_ambiguous_matches_unset() -> None:
    pr = _pr()
    finding = _llm_finding(title="Dangerous eval call", description="Dynamic evaluation.")
    pr.files[0].patch = (
        "@@ -0,0 +1,2 @@\n"
        "+eval(first_value)\n"
        "+eval(second_value)\n"
    )

    assert audit_service._infer_llm_line(finding, pr) is None

    pr.files[0].patch = None
    assert audit_service._infer_llm_line(finding, pr) is None


@pytest.mark.parametrize(
    ("llm_summary", "findings", "expected"),
    [
        (
            "Too short.",
            [
                _finding(severity=Severity.CRITICAL),
                _finding(file="src/high.py", severity=Severity.HIGH),
                _finding(file="src/low.py", severity=Severity.LOW),
            ],
            "3 issues found: 1 critical, 1 high",
        ),
        ("", [], "No issues found"),
    ],
)
def test_summary_fallback_for_empty_or_short_llm_summary(
    llm_summary: str,
    findings: list[Finding],
    expected: str,
) -> None:
    assert audit_service._summary_or_fallback(llm_summary, findings) == expected


def test_summary_fallback_when_summary_is_contained_in_a_finding_title() -> None:
    summary = "This is a sufficiently detailed summary for the report"
    finding = _finding(title=f"{summary} with additional context")

    assert audit_service._summary_or_fallback(summary, [finding]) == "1 issues found: 1 high"


def test_summary_keeps_a_useful_llm_summary() -> None:
    summary = "The change adds a safe and well-tested feature with no notable concerns."

    assert audit_service._summary_or_fallback(summary, [_finding()]) == summary


async def _async_value(value: object) -> object:
    return value
