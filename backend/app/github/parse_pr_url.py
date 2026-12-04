import re
from urllib.parse import urlsplit


_PR_PATH = re.compile(
    r"^/([^/]+)/([^/]+)/pull/([1-9][0-9]*)(?:/(?:files|commits))?/?$"
)


def parse_pr_url(url: str) -> tuple[str, str, int]:
    """Parse a GitHub pull request URL into its owner, repository, and number."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError("Pull request URL must not be empty.")

    try:
        parsed = urlsplit(url.strip())
    except ValueError as exc:
        raise ValueError("Invalid GitHub pull request URL.") from exc

    if parsed.scheme.lower() != "https" or parsed.netloc.lower() != "github.com":
        raise ValueError("URL must use the https://github.com host.")

    match = _PR_PATH.fullmatch(parsed.path)
    if match is None:
        raise ValueError(
            "URL must point to a GitHub pull request, such as "
            "https://github.com/owner/repo/pull/123."
        )

    owner, repo, number = match.groups()
    return owner, repo, int(number)
