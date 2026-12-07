import asyncio
from datetime import datetime, timezone
from pathlib import Path

from benchmark.run import (
    BenchmarkCase,
    CaseMetrics,
    CaseResult,
    ExpectedFinding,
    FalsePositiveDetail,
    _render_results,
    calculate_metrics,
    evaluate_case,
    finding_matches_expected,
    load_cases,
    run_case,
)
from app.models import Finding, Severity


def _finding(
    *,
    file: str = "app/db.py",
    title: str = "Potential issue",
    description: str = "No details.",
) -> Finding:
    return Finding(
        id="test-finding",
        category="pattern",
        severity=Severity.HIGH,
        title=title,
        description=description,
        file=file,
    )


def test_finding_matches_by_exact_file_and_case_insensitive_keyword() -> None:
    expected = ExpectedFinding(
        category="pattern",
        file="app/db.py",
        keywords=("SQL",),
    )

    assert finding_matches_expected(
        _finding(description="Unsafe SQL interpolation was added."),
        expected,
    )
    assert not finding_matches_expected(
        _finding(file="other/db.py", description="Unsafe SQL interpolation was added."),
        expected,
    )
    assert not finding_matches_expected(_finding(), expected)


def test_evaluate_case_counts_expected_once_and_unmatched_findings_as_false_positives() -> None:
    expected = [
        ExpectedFinding(
            category="pattern",
            file="app/db.py",
            keywords=("sql",),
        ),
        ExpectedFinding(
            category="secret",
            file="app/config.py",
            keywords=("token",),
        ),
    ]
    case = BenchmarkCase(
        name="matching-test",
        tier="hard",
        description="",
        files=[],
        pr_title="",
        pr_description="",
        expected=expected,
    )

    result = evaluate_case(
        case,
        [
            _finding(title="SQL issue"),
            _finding(title="Another SQL issue"),
            _finding(file="app/other.py", title="Unrelated"),
        ],
    )

    assert result.expected == 2
    assert result.caught == 1
    assert len(result.missed) == 1
    assert result.false_positives == 1


def test_recall_and_precision_math() -> None:
    assert calculate_metrics(expected=5, caught=3, false_positives=2) == (0.6, 0.6)
    assert calculate_metrics(expected=0, caught=0, false_positives=0) == (0.0, 0.0)


def test_clean_case_has_no_expected_findings() -> None:
    cases_dir = Path(__file__).resolve().parents[1] / "benchmark" / "cases"
    clean_case = next(case for case in load_cases(cases_dir) if case.name == "case-08-clean")

    result = evaluate_case(clean_case, [])

    assert clean_case.expected == []
    assert clean_case.tier == "clean"
    assert result.expected == 0
    assert result.caught == 0
    assert result.missed == []
    assert result.false_positives == 0


def test_test_file_findings_are_excluded_from_false_positives_by_default() -> None:
    cases_dir = Path(__file__).resolve().parents[1] / "benchmark" / "cases"
    clean_case = next(case for case in load_cases(cases_dir) if case.name == "case-08-clean")
    finding = _finding(title="TLS certificate verification disabled (test file)")

    excluded = evaluate_case(clean_case, [finding])
    included = evaluate_case(clean_case, [finding], exclude_test_findings=False)

    assert excluded.false_positives == 0
    assert excluded.false_positives_detail == []
    assert included.false_positives == 1
    assert included.false_positives_detail[0].source == "rule"


def test_offline_mode_marks_package_cases_as_skipped() -> None:
    cases_dir = Path(__file__).resolve().parents[1] / "benchmark" / "cases"
    package_case = next(
        case
        for case in load_cases(cases_dir)
        if case.name == "case-01-pr-2-demo"
    )

    result = asyncio.run(run_case(package_case, mode="rules", offline=True))

    assert result.skipped is True
    assert result.expected == 3


def test_results_include_tier_breakdown_and_both_mode_comparison() -> None:
    expected_item = ExpectedFinding(
        category="pattern",
        file="app/db.py",
        keywords=("sql",),
    )
    result = CaseResult(
        name="comparison-test",
        tier="hard",
        expected=1,
        caught=1,
        missed=[],
        false_positives=1,
        false_positives_detail=[
            FalsePositiveDetail(
                case="comparison-test",
                source="llm",
                title="Unmatched AI suggestion",
            )
        ],
        rules_only=CaseMetrics(caught=0, missed=[expected_item], false_positives=0),
        rules_plus_llm=CaseMetrics(caught=1, missed=[], false_positives=1),
    )

    output = _render_results(
        [result],
        mode="both",
        provider="ollama",
        model="test-model",
        timestamp=datetime(2026, 12, 6, tzinfo=timezone.utc),
    )

    assert "## Per-tier breakdown" in output
    assert "| hard | 1 / 0 | 1 | 1 | 0 | 1 | 100.0% | 50.0% |" in output
    assert "## Rules-only vs rules + LLM" in output
    assert "| Rules only | 0 | 1 | 0 | 0.0% | 0.0% |" in output
    assert "| Rules + LLM | 1 | 0 | 1 | 100.0% | 50.0% |" in output
    assert "## False positives detail" in output
    assert "**comparison-test** (`llm`): Unmatched AI suggestion" in output
    assert "Test-file findings ending in `(test file)` are excluded" in output
