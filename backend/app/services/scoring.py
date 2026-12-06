from collections import defaultdict
from typing import Literal

from app.checks.path_utils import is_test_path
from app.models import FileRisk, Finding, Severity

RiskLevel = Literal["low", "medium", "high", "critical"]

_SEVERITY_WEIGHTS = {
    Severity.CRITICAL: 30,
    Severity.HIGH: 15,
    Severity.MEDIUM: 6,
    Severity.LOW: 2,
    Severity.INFO: 0,
}


def _level(score: int) -> RiskLevel:
    if score < 25:
        return "low"
    if score < 50:
        return "medium"
    if score < 75:
        return "high"
    return "critical"


def score_files(findings: list[Finding]) -> list[FileRisk]:
    grouped: dict[str, list[Finding]] = defaultdict(list)
    for finding in findings:
        grouped[finding.file].append(finding)

    file_risks: list[FileRisk] = []
    for filename, file_findings in sorted(grouped.items()):
        test_file = is_test_path(filename)
        total = 0.0
        for finding in file_findings:
            confidence = 1.0
            if finding.source == "llm" and finding.confidence is not None:
                confidence = finding.confidence
            total += (
                _SEVERITY_WEIGHTS[finding.severity]
                * confidence
                * (0.25 if test_file else 1.0)
            )
        score = min(100, int(round(total)))
        file_risks.append(
            FileRisk(
                file=filename,
                score=score,
                level=_level(score),
                finding_count=len(file_findings),
                is_test_file=test_file,
            )
        )
    return file_risks


def score_report(file_risks: list[FileRisk]) -> tuple[int, RiskLevel]:
    if not file_risks:
        return 0, "low"

    scores = sorted((risk.score for risk in file_risks), reverse=True)
    score = min(100, int(round(scores[0] + 0.25 * sum(scores[1:]))))
    return score, _level(score)
