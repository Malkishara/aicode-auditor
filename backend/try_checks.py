import argparse
import asyncio

from app.checks.packages import check_packages
from app.checks.patterns import check_patterns
from app.checks.secrets import check_secrets
from app.github.fetch_pr import fetch_pr
from app.github.parse_pr_url import parse_pr_url


async def main() -> None:
    parser = argparse.ArgumentParser(description="Run deterministic checks on a GitHub pull request.")
    parser.add_argument("url", help="GitHub pull request URL")
    args = parser.parse_args()

    owner, repo, number = parse_pr_url(args.url)
    pull_request = await fetch_pr(owner, repo, number)
    findings = [
        *check_secrets(pull_request.files),
        *check_patterns(pull_request.files),
        *await check_packages(pull_request.files),
    ]
    for finding in findings:
        line = f":{finding.line}" if finding.line is not None else ""
        print(f"[{finding.severity.value.upper()}] {finding.file}{line} - {finding.title}")


if __name__ == "__main__":
    asyncio.run(main())
