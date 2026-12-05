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


def _finding(file: str = "src/app.py") -> Finding:
    return Finding(
        id="rule-1",
        category="pattern",
        severity=Severity.HIGH,
        title="Unsafe pattern",
        description="A risky pattern was added.",
        file=file,
    )


@pytest.fixture(autouse=True)
def clear_report_store() -> None:
    audit_service._reports.clear()


@pytest.mark.asyncio
async def test_run_audit_completes_flow_and_merges_sorted_findings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(audit_service, "fetch_pr", lambda *args: _async_value(_pr()))
    monkeypatch.setattr(audit_service, "check_secrets", lambda files: [_finding()])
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
                    category="logic",
                    severity=Severity.CRITICAL,
                    title="Logic flaw",
                    description="A logic flaw exists.",
                    suggestion="Fix it.",
                    confidence=0.8,
                )
            ],
        )
        result._token_usage = {"input_tokens": 12, "output_tokens": 7}
        return result

    monkeypatch.setattr(audit_service, "review_pr", review)

    report = await audit_service.run_audit(
        "https://github.com/acme/widget/pull/42"
    )

    assert report.pr_title == "Add feature"
    assert report.summary == "AI found a critical issue."
    assert [finding.severity for finding in report.findings] == [
        Severity.CRITICAL,
        Severity.HIGH,
        Severity.HIGH,
    ]
    assert report.findings[0].source == "llm"
    assert report.findings[0].confidence == 0.8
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
    assert report.llm.error == "model unavailable"
    assert report.summary.startswith("AI review was unavailable.")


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

    assert report.summary == "No issues found."
    assert report.llm.error is None
    assert report.llm.input_tokens == 0


async def _async_value(value: object) -> object:
    return value
