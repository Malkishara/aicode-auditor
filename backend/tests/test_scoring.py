import pytest

from app.models import FileRisk, Finding, Severity
from app.services.scoring import score_files, score_report


def _finding(
    severity: Severity,
    file: str = "src/app.py",
    *,
    source: str = "rule",
    confidence: float | None = None,
) -> Finding:
    return Finding(
        id=f"{file}-{severity.value}",
        category="pattern",
        severity=severity,
        title="Finding",
        description="Description",
        file=file,
        source=source,
        confidence=confidence,
    )


@pytest.mark.parametrize(
    ("severity", "expected"),
    [
        (Severity.CRITICAL, 40),
        (Severity.HIGH, 20),
        (Severity.MEDIUM, 8),
        (Severity.LOW, 3),
        (Severity.INFO, 0),
    ],
)
def test_severity_weights(severity: Severity, expected: int) -> None:
    assert score_files([_finding(severity)])[0].score == expected


def test_llm_confidence_scales_finding_weight() -> None:
    finding = _finding(Severity.HIGH, source="llm", confidence=0.5)

    assert score_files([finding])[0].score == 10


def test_findings_in_test_files_are_discounted() -> None:
    finding = _finding(Severity.CRITICAL, "tests/test_app.py")

    file_risk = score_files([finding])[0]

    assert file_risk.score == 10
    assert file_risk.is_test_file is True


@pytest.mark.parametrize(
    ("score", "level"),
    [
        (0, "low"),
        (24, "low"),
        (25, "medium"),
        (49, "medium"),
        (50, "high"),
        (74, "high"),
        (75, "critical"),
        (100, "critical"),
    ],
)
def test_risk_level_thresholds(score: int, level: str) -> None:
    file_risk = FileRisk(
        file="src/app.py",
        score=score,
        level=level,
        finding_count=0,
        is_test_file=False,
    )

    assert score_report([file_risk]) == (score, level)


def test_overall_score_uses_highest_plus_quarter_of_other_files() -> None:
    file_risks = [
        FileRisk(file="a.py", score=80, level="critical", finding_count=1, is_test_file=False),
        FileRisk(file="b.py", score=40, level="medium", finding_count=1, is_test_file=False),
        FileRisk(file="c.py", score=20, level="low", finding_count=1, is_test_file=False),
    ]

    assert score_report(file_risks) == (95, "critical")


def test_overall_score_is_capped_and_empty_input_is_low() -> None:
    file_risks = [
        FileRisk(file=f"{index}.py", score=100, level="critical", finding_count=1, is_test_file=False)
        for index in range(5)
    ]

    assert score_report(file_risks) == (100, "critical")
    assert score_report([]) == (0, "low")
