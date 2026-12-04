import argparse
import asyncio

from app.github.fetch_pr import fetch_pr
from app.github.parse_pr_url import parse_pr_url


async def main() -> None:
    parser = argparse.ArgumentParser(description="Fetch GitHub pull request details.")
    parser.add_argument("url", help="GitHub pull request URL")
    args = parser.parse_args()

    owner, repo, number = parse_pr_url(args.url)
    pull_request = await fetch_pr(owner, repo, number)
    print(pull_request.title)
    for changed_file in pull_request.files:
        print(changed_file.filename)


if __name__ == "__main__":
    asyncio.run(main())
