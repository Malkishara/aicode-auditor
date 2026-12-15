from urllib.parse import quote

import httpx

from app.config import settings
from app.checks.coverage import is_binary_file, is_lockfile
from app.models import ChangedFile, PullRequestData

_API_URL = "https://api.github.com"
_PATCH_LIMIT = 60_000
_MAX_FILE_PAGES = 3


class GitHubError(Exception):
    """Raised when a GitHub API request fails."""


class PrNotFoundError(GitHubError):
    """Raised when the requested pull request does not exist or is inaccessible."""


class GitHubRateLimitError(GitHubError):
    """Raised when GitHub rejects a request due to API rate limiting."""


def _is_rate_limited(response: httpx.Response) -> bool:
    if response.status_code == 429:
        return True
    if response.status_code != 403:
        return False

    headers = {name.lower() for name in response.headers}
    remaining = response.headers.get("x-ratelimit-remaining")
    return (
        "retry-after" in headers
        or "x-ratelimit-limit" in headers
        or remaining == "0"
    )


def _is_excluded_file(filename: str) -> bool:
    path_parts = filename.replace("\\", "/").lower().split("/")
    return "node_modules" in path_parts or "dist" in path_parts


def _raise_for_github_error(response: httpx.Response) -> None:
    if response.is_success:
        return
    message = f"GitHub API returned HTTP {response.status_code}."
    try:
        details = response.json().get("message")
        if details:
            message = f"{message} {details}"
    except (ValueError, AttributeError):
        pass

    if response.status_code == 404:
        raise PrNotFoundError(message)
    if _is_rate_limited(response):
        raise GitHubRateLimitError(message)
    raise GitHubError(message)


async def fetch_pr(owner: str, repo: str, number: int) -> PullRequestData:
    """Fetch pull request metadata and a bounded set of changed file patches."""
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if settings.github_token:
        headers["Authorization"] = f"Bearer {settings.github_token}"

    owner_path = quote(owner, safe="")
    repo_path = quote(repo, safe="")
    pull_url = f"{_API_URL}/repos/{owner_path}/{repo_path}/pulls/{number}"
    files_url = f"{pull_url}/files"
    changed_files: list[ChangedFile] = []
    patch_size = 0
    truncated = False

    try:
        async with httpx.AsyncClient(timeout=10.0, headers=headers) as client:
            pull_response = await client.get(pull_url)
            _raise_for_github_error(pull_response)
            pull = pull_response.json()

            for page in range(1, _MAX_FILE_PAGES + 1):
                files_response = await client.get(
                    files_url,
                    params={"per_page": 100, "page": page},
                )
                _raise_for_github_error(files_response)
                page_files = files_response.json()

                for file_data in page_files:
                    patch = file_data.get("patch")
                    filename = file_data.get("filename", "")
                    if _is_excluded_file(filename):
                        continue
                    if is_lockfile(filename) or is_binary_file(filename):
                        changed_files.append(
                            ChangedFile(
                                filename=filename,
                                status=file_data["status"],
                                additions=file_data["additions"],
                                deletions=file_data["deletions"],
                                patch=None,
                            )
                        )
                        continue
                    if not patch:
                        changed_files.append(
                            ChangedFile(
                                filename=filename,
                                status=file_data["status"],
                                additions=file_data["additions"],
                                deletions=file_data["deletions"],
                                patch=None,
                            )
                        )
                        continue

                    remaining = _PATCH_LIMIT - patch_size
                    if remaining <= 0:
                        truncated = True
                        break
                    if len(patch) > remaining:
                        patch = patch[:remaining]
                        truncated = True

                    changed_files.append(
                        ChangedFile(
                            filename=filename,
                            status=file_data["status"],
                            additions=file_data["additions"],
                            deletions=file_data["deletions"],
                            patch=patch,
                        )
                    )
                    patch_size += len(patch)

                    if truncated:
                        break

                if truncated or len(page_files) < 100:
                    break
                if page == _MAX_FILE_PAGES:
                    truncated = True
    except httpx.HTTPError as exc:
        raise GitHubError(f"GitHub API request failed: {exc}") from exc

    return PullRequestData(
        title=pull["title"],
        description=pull.get("body"),
        author=pull["user"]["login"],
        base_branch=pull["base"]["ref"],
        head_branch=pull["head"]["ref"],
        files=changed_files,
        truncated=truncated,
    )
