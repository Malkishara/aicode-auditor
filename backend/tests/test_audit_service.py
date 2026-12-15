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
    confidence: float | None = None,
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
        confidence=confidence,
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

    async def review(pr: PullRequestData) -> LLMReview:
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
        result._findings_dropped_by_reason = {
            "low_confidence": 2,
            "unknown_file": 4,
        }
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
    assert report.stats.duplicates_dropped == 0
    assert report.stats.llm_findings_kept == 1
    assert report.stats.llm_findings_dropped == 7
    assert report.stats.llm_findings_dropped_by_reason == {
        "low_confidence": 2,
        "sensitive_or_suspicious": 1,
        "unknown_file": 4,
    }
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
async def test_unlocated_llm_finding_is_kept_and_test_file_finding_is_dropped(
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

    async def review(pr: PullRequestData) -> LLMReview:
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
                LLMFinding(
                    file="src/app.py",
                    line=1,
                    category="logic",
                    severity=Severity.HIGH,
                    title="Undefined variables",
                    description="The change has a concerning issue.",
                    suggestion="Review the change.",
                    confidence=0.9,
                ),
            ],
        )

    monkeypatch.setattr(audit_service, "review_pr", review)

    report = await audit_service.run_audit(
        "https://github.com/acme/widget/pull/42"
    )

    assert len(report.findings) == 1
    assert report.findings[0].title == "Missing authorization"
    assert report.findings[0].line is None
    assert report.stats.llm_findings_kept == 1
    assert report.stats.llm_findings_dropped == 2
    assert report.stats.llm_findings_dropped_by_reason == {
        "invalid_title": 1,
        "test_file": 1,
    }


def test_dedupe_llm_findings_by_line_or_clear_matching_title() -> None:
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


def test_division_by_zero_is_not_deduped_against_eval() -> None:
    rules = [_finding(line=12, title="Use of eval", source="rule")]
    llm_findings = [
        _finding(
            line=13,
            title="Division by zero",
            source="llm",
        )
    ]

    kept, dropped_count = audit_service._dedupe_llm_findings(rules, llm_findings)

    assert dropped_count == 0
    assert [finding.title for finding in kept] == ["Division by zero"]


def test_llm_findings_dedupe_by_line_or_normalized_title_and_keep_confidence() -> None:
    llm_findings = [
        _finding(
            file="src/line.py",
            line=10,
            title="First title",
            source="llm",
            confidence=0.4,
        ),
        _finding(
            file="src/line.py",
            line=10,
            title="Different title",
            source="llm",
            confidence=0.9,
        ),
        _finding(
            file="src/title-a.py",
            line=20,
            title="Same title",
            source="llm",
            confidence=0.6,
        ),
        _finding(
            file="src/title-b.py",
            line=21,
            title="SAME_title!",
            source="llm",
            confidence=0.8,
        ),
        _finding(
            file="src/unlocated.py",
            title="First unlocated",
            source="llm",
            confidence=0.7,
        ),
        _finding(
            file="src/unlocated.py",
            title="Second unlocated",
            source="llm",
            confidence=0.6,
        ),
    ]

    kept, dropped_count = audit_service._dedupe_llm_findings_against_each_other(
        llm_findings
    )

    assert dropped_count == 2
    assert [finding.title for finding in kept] == [
        "Different title",
        "SAME_title!",
        "First unlocated",
        "Second unlocated",
    ]


@pytest.mark.parametrize(
    ("title", "description"),
    [
        ("API_KEY exposure", "A value was exposed."),
        ("A finding", "The code contains a secret value."),
        ("A finding", "The credential may be reused."),
        ("Suspicious activity", "A value was exposed."),
    ],
)
def test_sensitive_or_suspicious_llm_findings_are_dropped(
    title: str,
    description: str,
) -> None:
    finding = _llm_finding(title=title, description=description)

    assert audit_service._llm_finding_drop_reason(finding, _pr()) == (
        "sensitive_or_suspicious"
    )


def test_undefined_variable_filter_matches_module_assignment_only() -> None:
    pr = _pr()
    pr.files[0].patch = (
        "@@ -0,0 +1,3 @@\n"
        "+CONFIG_VALUE = 1\n"
        "+def handler():\n"
        "+    LOCAL_VALUE = 2\n"
    )
    module_variable_finding = _llm_finding(
        title="Undefined variables",
        description="CONFIG_VALUE is undefined.",
    )
    local_variable_finding = _llm_finding(
        title="Undefined variables",
        description="LOCAL_VALUE is undefined.",
    )

    assert audit_service._llm_finding_drop_reason(module_variable_finding, pr) == (
        "module_level_variable"
    )
    assert audit_service._llm_finding_drop_reason(local_variable_finding, pr) is None


def test_llm_finding_cap_sorts_by_severity_then_confidence() -> None:
    findings = [
        _finding(
            title="Critical",
            severity=Severity.CRITICAL,
            source="llm",
            confidence=0.1,
        ),
        _finding(
            title="High medium",
            severity=Severity.HIGH,
            source="llm",
            confidence=0.8,
        ),
        _finding(
            title="High strongest",
            severity=Severity.HIGH,
            source="llm",
            confidence=0.95,
        ),
        _finding(
            title="High lowest",
            severity=Severity.HIGH,
            source="llm",
            confidence=0.6,
        ),
        _finding(
            title="Medium strongest",
            severity=Severity.MEDIUM,
            source="llm",
            confidence=0.99,
        ),
        _finding(
            title="Medium lowest",
            severity=Severity.MEDIUM,
            source="llm",
            confidence=0.7,
        ),
        _finding(
            title="Low highest",
            severity=Severity.LOW,
            source="llm",
            confidence=1.0,
        ),
    ]

    kept, dropped_count = audit_service._limit_llm_findings(findings)

    assert dropped_count == 2
    assert [finding.title for finding in kept] == [
        "Critical",
        "High strongest",
        "High medium",
        "High lowest",
        "Medium strongest",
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


@pytest.mark.parametrize(
    ("description", "expected_line"),
    [
        ("Calling len(numbers) is unsafe.", 21),
        ("The call open( reads the user path.", 22),
    ],
)
def test_infer_llm_line_from_code_snippet_words(
    description: str,
    expected_line: int,
) -> None:
    pr = _pr()
    pr.files[0].patch = (
        "@@ -0,0 +21,2 @@\n"
        "+if len(numbers) == 0: return 0\n"
        '+open(path, "r")\n'
    )
    finding = _llm_finding(description=description)

    assert audit_service._infer_llm_line(finding, pr) == expected_line


@pytest.mark.parametrize(
    ("function_name", "expected_line"),
    [
        ("check_password", 41),
        ("average", 44),
        ("read_report", 47),
        ("run", 50),
    ],
)
def test_infer_llm_line_prefers_matching_function_definition(
    function_name: str,
    expected_line: int,
) -> None:
    pr = _pr()
    pr.files[0].patch = (
        "@@ -0,0 +41,12 @@\n"
        "+def check_password():\n"
        "+    pass\n"
        "+check_password()\n"
        "+def average():\n"
        "+    pass\n"
        "+average()\n"
        "+def read_report():\n"
        "+    pass\n"
        "+read_report()\n"
        "+def run():\n"
        "+    pass\n"
        "+run()\n"
    )
    finding = _llm_finding(
        description=f"The {function_name} function has a problem."
    )

    assert audit_service._infer_llm_line(finding, pr) == expected_line


def test_infer_llm_line_preserves_a_line_supplied_by_the_model() -> None:
    finding = _llm_finding(line=42)

    assert audit_service._infer_llm_line(finding, _pr()) == 42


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
    ("title", "description", "expected"),
    [
        (
            "Division by zero",
            "Line 10| x, line 11| y, and line 12| z caused this.",
            "This code divides by len(...) without checking for an empty input, "
            "which raises ZeroDivisionError.",
        ),
        (
            "Path traversal",
            "A" * 301,
            "A user-supplied path is joined to a base directory without validation, "
            "allowing ../ to escape it.",
        ),
        (
            "Missing input validation",
            "value = request.get()\nprint(value)",
            "Input is used without checking its type or content.",
        ),
    ],
)
def test_llm_finding_replaces_unusable_descriptions(
    title: str,
    description: str,
    expected: str,
) -> None:
    finding = _llm_finding(title=title, description=description)

    assert audit_service._postprocess_llm_finding(finding).description == expected


def test_llm_finding_description_is_reduced_to_one_sentence() -> None:
    finding = _llm_finding(
        title="Other issue",
        description="Input is not checked. A second sentence is unnecessary.",
    )

    assert audit_service._postprocess_llm_finding(finding).description == (
        "Input is not checked."
    )


@pytest.mark.parametrize(
    ("title", "expected_severity"),
    [
        ("Path traversal", Severity.HIGH),
        ("PATH TRAVERSAL", Severity.HIGH),
        ("SQL injection", Severity.HIGH),
        ("Missing authentication", Severity.HIGH),
        ("Unsafe deserialization", Severity.HIGH),
        ("InSeCuRe PaSsWoRd CoMpArIsOn", Severity.MEDIUM),
        ("Division by zero", Severity.MEDIUM),
        ("Missing input validation", Severity.MEDIUM),
    ],
)
def test_llm_finding_applies_severity_floors(
    title: str,
    expected_severity: Severity,
) -> None:
    finding = _llm_finding(title=title, severity=Severity.LOW)

    assert audit_service._postprocess_llm_finding(finding).severity == expected_severity


def test_insecure_password_comparison_gets_fixed_description() -> None:
    finding = _llm_finding(
        title="Insecure password comparison",
        description="The password is compared with ==.",
    )

    processed = audit_service._postprocess_llm_finding(finding)

    assert processed is not None
    assert processed.description == (
        "The password is compared with ==, which is not constant-time and suggests "
        "plain-text storage. Use a hashed comparison such as hmac.compare_digest "
        "or a password hashing library."
    )


@pytest.mark.parametrize(
    ("title", "description", "expected_suggestion"),
    [
        (
            "Potential path traversal",
            "The path is user controlled.",
            "Resolve the path and verify it stays inside the allowed directory.",
        ),
        (
            "Division by zero",
            "The divisor can be empty.",
            "Check for an empty list before dividing.",
        ),
        (
            "Insecure password comparison",
            "The password comparison is unsafe.",
            "Compare a securely hashed password using a constant-time verification function.",
        ),
        (
            "Undefined variables",
            "The referenced name is undefined.",
            "Define the name before using it, or correct the reference.",
        ),
        (
            "Missing input validation",
            "The input is used without validation.",
            "Validate input type and content before using it.",
        ),
    ],
)
def test_llm_finding_fills_empty_suggestion_from_title(
    title: str,
    description: str,
    expected_suggestion: str,
) -> None:
    finding = _llm_finding(
        title=title,
        description=description,
    ).model_copy(update={"suggestion": "  "})
    processed = audit_service._postprocess_llm_finding(finding)

    assert processed is not None
    assert processed.suggestion == expected_suggestion


def test_llm_finding_keeps_existing_suggestion_and_does_not_lower_severity() -> None:
    finding = _llm_finding(
        title="Path traversal",
        severity=Severity.CRITICAL,
    )

    processed = audit_service._postprocess_llm_finding(finding)

    assert processed.suggestion == "Fix it."
    assert processed.severity == Severity.CRITICAL


@pytest.mark.parametrize(
    ("description", "expected_title", "expected_severity"),
    [
        ("The filename is used without validation.", "Path traversal", Severity.HIGH),
        ("The path is user controlled.", "Path traversal", Severity.HIGH),
        ("The ../ segment escapes the directory.", "Path traversal", Severity.HIGH),
        ("The code uses open( with a user path.", "Path traversal", Severity.HIGH),
        (
            "The password == comparison can be bypassed.",
            "Insecure password comparison",
            Severity.MEDIUM,
        ),
    ],
)
def test_llm_finding_retitles_from_description(
    description: str,
    expected_title: str,
    expected_severity: Severity,
) -> None:
    finding = _llm_finding(
        title="Other issue",
        description=description,
        severity=Severity.LOW,
    )

    processed = audit_service._postprocess_llm_finding(finding)

    assert processed is not None
    assert processed.title == expected_title
    assert processed.severity == expected_severity


@pytest.mark.parametrize(
    ("description", "expected_title"),
    [
        ("The name is undefined.", "Undefined variables"),
        ("The filename has no validation.", "Path traversal"),
        ("The password == check is unsafe.", "Insecure password comparison"),
    ],
)
def test_undefined_variables_is_kept_or_retitle_applied(
    description: str,
    expected_title: str,
) -> None:
    finding = _llm_finding(
        title="Undefined variables",
        description=description,
    )

    processed = audit_service._postprocess_llm_finding(finding)

    assert processed is not None
    assert processed.title == expected_title


def test_undefined_variables_without_evidence_is_dropped() -> None:
    for description in (
        "The change has a concerning issue.",
        "The behavior is undefined.",
    ):
        finding = _llm_finding(
            title="Undefined variables",
            description=description,
        )

        assert audit_service._postprocess_llm_finding(finding) is None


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
