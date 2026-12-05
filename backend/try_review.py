import argparse
import asyncio
from time import perf_counter

from app.checks.packages import check_packages
from app.checks.patterns import check_patterns
from app.checks.secrets import check_secrets
from app.config import settings
from app.github.fetch_pr import GitHubError, fetch_pr
from app.github.parse_pr_url import parse_pr_url
from app.llm.client import LLMError, review_pr
from app.models import Finding


async def _review_url(
    url: str,
) -> tuple[str, list[Finding], dict[str, int], str, str, float]:
    started_at = perf_counter()
    owner, repository, number = parse_pr_url(url)
    pull_request = await fetch_pr(owner, repository, number)
    rule_findings = [
        *check_secrets(pull_request.files),
        *check_patterns(pull_request.files),
        *(await check_packages(pull_request.files)),
    ]
    review = await review_pr(pull_request, rule_findings)
    provider = settings.llm_provider
    model = (
        settings.anthropic_model
        if provider == "anthropic"
        else settings.ollama_model
    )
    return (
        review.summary,
        review.findings,
        review.token_usage or {"input_tokens": 0, "output_tokens": 0},
        provider,
        model,
        perf_counter() - started_at,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Review a GitHub pull request.")
    parser.add_argument("url", help="GitHub pull request URL")
    args = parser.parse_args()

    try:
        summary, findings, usage, provider, model, elapsed = asyncio.run(
            _review_url(args.url)
        )
    except (ValueError, GitHubError, LLMError) as exc:
        parser.exit(1, f"Review failed: {exc}\n")

    print(f"Provider: {provider} (model: {model})")
    print(summary)
    for finding in findings:
        line = str(finding.line) if finding.line is not None else "?"
        print(
            f"[{finding.severity.value.upper()}] {finding.file}:{line} - "
            f"{finding.title} ({finding.confidence:.2f})"
        )
    print(
        "Token usage: "
        f"input={usage['input_tokens']}, output={usage['output_tokens']}"
    )
    print(f"Elapsed: {elapsed:.2f}s")


if __name__ == "__main__":
    main()
