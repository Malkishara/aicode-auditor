#!/usr/bin/env python3
import argparse
import asyncio
import json
import sys
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
BACKEND_PATH = PROJECT_ROOT / "backend"
if str(BACKEND_PATH) not in sys.path:
    sys.path.insert(0, str(BACKEND_PATH))

from app import config  # noqa: E402
from app.checks.packages import check_packages  # noqa: E402
from app.checks.path_utils import is_test_path  # noqa: E402
from app.checks.patterns import check_patterns  # noqa: E402
from app.checks.secrets import check_secrets  # noqa: E402
from app.llm import client as llm_client  # noqa: E402
from app.llm.providers import anthropic_provider, ollama_provider  # noqa: E402
from app.models import ChangedFile, Finding, PullRequestData  # noqa: E402
from app.llm.schema import LLMFinding  # noqa: E402
from app.services.audit_service import (  # noqa: E402
    _dedupe_llm_findings,
    _llm_finding,
)


@dataclass(frozen=True)
class ExpectedFinding:
    category: str
    file: str
    keywords: tuple[str, ...]


@dataclass(frozen=True)
class BenchmarkCase:
    name: str
    tier: str
    description: str
    files: list[ChangedFile]
    pr_title: str
    pr_description: str
    expected: list[ExpectedFinding]

    def to_pull_request(self) -> PullRequestData:
        return PullRequestData(
            title=self.pr_title,
            description=self.pr_description,
            author="benchmark",
            base_branch="main",
            head_branch="benchmark",
            files=self.files,
        )


@dataclass(frozen=True)
class CaseMetrics:
    caught: int
    missed: list[ExpectedFinding]
    false_positives: int


@dataclass(frozen=True)
class FalsePositiveDetail:
    case: str
    source: str
    title: str


@dataclass(frozen=True)
class CaseResult:
    name: str
    tier: str
    expected: int
    caught: int
    missed: list[ExpectedFinding]
    false_positives: int
    false_positives_detail: list[FalsePositiveDetail] = field(default_factory=list)
    skipped: bool = False
    rules_only: CaseMetrics | None = None
    rules_plus_llm: CaseMetrics | None = None


def load_cases(cases_dir: Path) -> list[BenchmarkCase]:
    cases: list[BenchmarkCase] = []
    for path in sorted(cases_dir.glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        tier = data["tier"]
        if tier not in ("easy", "hard", "clean"):
            raise ValueError(f"{path}: tier must be easy, hard, or clean")
        changed_files = []
        for item in data["files"]:
            patch = item["patch"]
            additions = sum(
                line.startswith("+") and not line.startswith("+++")
                for line in patch.splitlines()
            )
            deletions = sum(
                line.startswith("-") and not line.startswith("---")
                for line in patch.splitlines()
            )
            changed_files.append(
                ChangedFile(
                    filename=item["filename"],
                    status="modified",
                    additions=additions,
                    deletions=deletions,
                    patch=patch,
                )
            )
        cases.append(
            BenchmarkCase(
                name=data["name"],
                tier=tier,
                description=data["description"],
                files=changed_files,
                pr_title=data["pr_title"],
                pr_description=data["pr_description"],
                expected=[
                    ExpectedFinding(
                        category=item["category"],
                        file=item["file"],
                        keywords=tuple(item["keywords"]),
                    )
                    for item in data["expected"]
                ],
            )
        )
    return cases


def finding_matches_expected(
    finding: Finding | LLMFinding,
    expected: ExpectedFinding,
) -> bool:
    if finding.file != expected.file:
        return False
    searchable_text = f"{finding.title}\n{finding.description}".casefold()
    return any(keyword.casefold() in searchable_text for keyword in expected.keywords)


def evaluate_case(
    case: BenchmarkCase,
    findings: list[Finding] | list[LLMFinding],
    *,
    exclude_test_findings: bool = True,
) -> CaseResult:
    matched_expected: set[int] = set()
    matched_findings: set[int] = set()

    for finding_index, finding in enumerate(findings):
        for expected_index, expected in enumerate(case.expected):
            if finding_matches_expected(finding, expected):
                matched_expected.add(expected_index)
                matched_findings.add(finding_index)

    missed = [
        expected
        for index, expected in enumerate(case.expected)
        if index not in matched_expected
    ]
    false_positives_detail = [
        FalsePositiveDetail(
            case=case.name,
            source=finding.source if isinstance(finding, Finding) else "llm",
            title=finding.title,
        )
        for index, finding in enumerate(findings)
        if index not in matched_findings
        and not (
            exclude_test_findings
            and finding.title.endswith("(test file)")
        )
    ]
    return CaseResult(
        name=case.name,
        tier=case.tier,
        expected=len(case.expected),
        caught=len(matched_expected),
        missed=missed,
        false_positives=len(false_positives_detail),
        false_positives_detail=false_positives_detail,
    )


def calculate_metrics(
    expected: int,
    caught: int,
    false_positives: int,
) -> tuple[float, float]:
    recall = caught / expected if expected else 0.0
    predicted_positive = caught + false_positives
    precision = caught / predicted_positive if predicted_positive else 0.0
    return recall, precision


def configure_llm(provider: str, model: str, min_confidence: float) -> None:
    updates: dict[str, str | float] = {
        "llm_provider": provider,
        "llm_min_confidence": min_confidence,
    }
    if provider == "anthropic":
        updates["anthropic_model"] = model
    else:
        updates["ollama_model"] = model

    selected_settings = replace(config.settings, **updates)
    config.settings = selected_settings
    llm_client.settings = selected_settings
    anthropic_provider.settings = selected_settings
    ollama_provider.settings = selected_settings


def _needs_package_check(case: BenchmarkCase) -> bool:
    return any(expected.category == "package" for expected in case.expected)


def _usable_llm_findings(
    review_findings: list[LLMFinding],
    pr: PullRequestData,
    rule_findings: list[Finding],
) -> list[Finding]:
    converted = [
        _llm_finding(finding, index, pr)
        for index, finding in enumerate(review_findings)
    ]
    located_non_test = [
        finding
        for finding in converted
        if finding.line is not None and not is_test_path(finding.file)
    ]
    unique, _ = _dedupe_llm_findings(rule_findings, located_non_test)
    return unique


async def run_case(
    case: BenchmarkCase,
    mode: str,
    offline: bool,
    exclude_test_findings: bool = True,
) -> CaseResult:
    if offline and _needs_package_check(case):
        return CaseResult(
            name=case.name,
            tier=case.tier,
            expected=len(case.expected),
            caught=0,
            missed=[],
            false_positives=0,
            skipped=True,
        )

    pr = case.to_pull_request()
    rule_findings = [
        *check_secrets(pr.files),
        *check_patterns(pr.files),
    ]
    if not offline:
        rule_findings.extend(await check_packages(pr.files))

    if mode == "rules":
        findings: list[Finding] | list[LLMFinding] = rule_findings
    else:
        review = await llm_client.review_pr(pr, rule_findings)
        llm_findings = _usable_llm_findings(review.findings, pr, rule_findings)
        if mode == "llm":
            findings = llm_findings
        else:
            rules_only = evaluate_case(
                case,
                rule_findings,
                exclude_test_findings=exclude_test_findings,
            )
            combined = evaluate_case(
                case,
                [*rule_findings, *llm_findings],
                exclude_test_findings=exclude_test_findings,
            )
            return replace(
                combined,
                rules_only=CaseMetrics(
                    caught=rules_only.caught,
                    missed=rules_only.missed,
                    false_positives=rules_only.false_positives,
                ),
                rules_plus_llm=CaseMetrics(
                    caught=combined.caught,
                    missed=combined.missed,
                    false_positives=combined.false_positives,
                ),
            )
    return evaluate_case(
        case,
        findings,
        exclude_test_findings=exclude_test_findings,
    )


def _format_table(results: list[CaseResult]) -> str:
    rows = [
        "| Tier | Case | Expected | Caught | Missed | False positives | Status |",
        "|---|---|---:|---:|---:|---:|---|",
    ]
    for result in results:
        if result.skipped:
            rows.append(
                f"| {result.tier} | {result.name} | {result.expected} | "
                "- | - | - | skipped |"
            )
        else:
            rows.append(
                f"| {result.tier} | {result.name} | {result.expected} | "
                f"{result.caught} | {len(result.missed)} | "
                f"{result.false_positives} | complete |"
            )
    return "\n".join(rows)


def _totals(
    results: list[CaseResult],
    metric_field: str | None = None,
) -> tuple[int, int, int, int]:
    completed = [result for result in results if not result.skipped]
    expected = sum(result.expected for result in completed)
    caught = 0
    missed = 0
    false_positives = 0
    for result in completed:
        if metric_field is None:
            metrics = CaseMetrics(
                caught=result.caught,
                missed=result.missed,
                false_positives=result.false_positives,
            )
        else:
            metrics = getattr(result, metric_field)
            if metrics is None:
                raise ValueError(f"Missing {metric_field} metrics for {result.name}")
        caught += metrics.caught
        missed += len(metrics.missed)
        false_positives += metrics.false_positives
    return expected, caught, missed, false_positives


def _format_tier_table(results: list[CaseResult]) -> str:
    rows = [
        "| Tier | Cases (run / skipped) | Expected | Caught | Missed | "
        "False positives | Recall | Precision |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for tier in ("easy", "hard", "clean"):
        tier_results = [result for result in results if result.tier == tier]
        completed_count = sum(not result.skipped for result in tier_results)
        skipped_count = len(tier_results) - completed_count
        expected, caught, missed, false_positives = _totals(tier_results)
        recall, precision = calculate_metrics(expected, caught, false_positives)
        rows.append(
            f"| {tier} | {completed_count} / {skipped_count} | {expected} | "
            f"{caught} | {missed} | {false_positives} | {recall:.1%} | "
            f"{precision:.1%} |"
        )
    return "\n".join(rows)


def _render_results(
    results: list[CaseResult],
    *,
    mode: str,
    provider: str,
    model: str,
    timestamp: datetime,
    min_confidence: float | None = None,
    exclude_test_findings: bool = True,
) -> str:
    completed = [result for result in results if not result.skipped]
    expected, caught, missed_count, false_positives = _totals(results)
    recall, precision = calculate_metrics(expected, caught, false_positives)

    lines = [
        "# Benchmark results",
        "",
        f"- Timestamp: {timestamp.astimezone(timezone.utc).isoformat()}",
        f"- Mode: `{mode}`",
        f"- Provider: `{provider}`",
        f"- Model: `{model}`",
    ]
    if min_confidence is not None:
        lines.append(f"- Minimum confidence: `{min_confidence:.2f}`")
    lines.append(
        "- Test-file findings ending in `(test file)` are "
        + ("excluded" if exclude_test_findings else "included")
        + " in false-positive counts."
    )
    lines.extend(
        [
            "",
            _format_table(results),
            "",
        ]
    )
    lines.extend(["## Per-tier breakdown", ""])
    if mode == "both":
        lines.append("The breakdown below uses rules + LLM combined findings.")
        lines.append("")
    lines.extend(
        [
            "Skipped cases are excluded from all metric totals.",
            "",
            _format_tier_table(results),
            "",
        ]
    )
    if mode == "both":
        rules_expected, rules_caught, rules_missed, rules_false_positives = _totals(
            results,
            "rules_only",
        )
        combined_expected, combined_caught, combined_missed, combined_false_positives = _totals(
            results,
            "rules_plus_llm",
        )
        rules_recall, rules_precision = calculate_metrics(
            rules_expected,
            rules_caught,
            rules_false_positives,
        )
        combined_recall, combined_precision = calculate_metrics(
            combined_expected,
            combined_caught,
            combined_false_positives,
        )
        lines.extend(
            [
                "## Rules-only vs rules + LLM",
                "",
                "| Results | Caught | Missed | False positives | Recall | Precision |",
                "|---|---:|---:|---:|---:|---:|",
                f"| Rules only | {rules_caught} | {rules_missed} | "
                f"{rules_false_positives} | {rules_recall:.1%} | "
                f"{rules_precision:.1%} |",
                f"| Rules + LLM | {combined_caught} | {combined_missed} | "
                f"{combined_false_positives} | {combined_recall:.1%} | "
                f"{combined_precision:.1%} |",
                "",
            ]
        )
    lines.extend(
        [
            "## Totals",
            "",
            f"- Cases: {len(completed)} complete, {len(results) - len(completed)} skipped",
            f"- Expected: {expected}",
            f"- Caught: {caught}",
            f"- Missed: {missed_count}",
            f"- False positives: {false_positives}",
            f"- Recall: {recall:.1%}",
            f"- Precision: {precision:.1%}",
            "",
            "## Missed",
            "",
        ]
    )
    missed_items = [
        (result.name, expected_item)
        for result in completed
        for expected_item in result.missed
    ]
    if missed_items:
        lines.extend(
            f"- **{case_name}**: `{item.category}` in `{item.file}` "
            f"(keywords: {', '.join(item.keywords)})"
            for case_name, item in missed_items
        )
    else:
        lines.append("No missed findings.")
    lines.extend(["", "## False positives detail", ""])
    false_positives = [
        finding
        for result in completed
        for finding in result.false_positives_detail
    ]
    if false_positives:
        lines.extend(
            f"- **{finding.case}** (`{finding.source}`): {finding.title}"
            for finding in false_positives
        )
    else:
        lines.append("No false positives.")
    lines.append("")
    return "\n".join(lines)


async def _run_all_cases(
    cases: list[BenchmarkCase],
    mode: str,
    offline: bool,
    exclude_test_findings: bool,
) -> list[CaseResult]:
    results: list[CaseResult] = []
    for case in cases:
        result = await run_case(case, mode, offline, exclude_test_findings)
        results.append(result)
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run local aicode-auditor benchmarks.")
    parser.add_argument("--mode", choices=("rules", "llm", "both"), default="rules")
    parser.add_argument("--provider", choices=("ollama", "anthropic"))
    parser.add_argument("--model")
    parser.add_argument("--min-confidence", type=float)
    parser.add_argument(
        "--exclude-test-findings",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Exclude findings ending in '(test file)' from false-positive counts.",
    )
    parser.add_argument(
        "--cases-dir",
        type=Path,
        default=Path(__file__).resolve().parent / "cases",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Skip package registry checks and cases that expect package findings.",
    )
    args = parser.parse_args(argv)

    min_confidence = (
        config.settings.llm_min_confidence
        if args.min_confidence is None
        else args.min_confidence
    )
    if not 0 <= min_confidence <= 1:
        parser.error("--min-confidence must be between 0 and 1.")
    provider = args.provider or config.settings.llm_provider
    model = args.model or (
        config.settings.anthropic_model
        if provider == "anthropic"
        else config.settings.ollama_model
    )
    if args.mode != "rules":
        configure_llm(provider, model, min_confidence)

    cases = load_cases(args.cases_dir)
    results = asyncio.run(
        _run_all_cases(
            cases,
            args.mode,
            args.offline,
            args.exclude_test_findings,
        )
    )
    timestamp = datetime.now(timezone.utc)
    output = _render_results(
        results,
        mode=args.mode,
        provider=provider if args.mode != "rules" else "not used",
        model=model if args.mode != "rules" else "not used",
        min_confidence=min_confidence if args.mode != "rules" else None,
        exclude_test_findings=args.exclude_test_findings,
        timestamp=timestamp,
    )
    print(output)

    results_path = PROJECT_ROOT / "benchmark" / "results.md"
    results_path.write_text(output, encoding="utf-8")
    print(f"\nWrote {results_path.relative_to(PROJECT_ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
