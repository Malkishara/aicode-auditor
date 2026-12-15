from collections.abc import Callable
from types import SimpleNamespace

import httpx
import pytest

import app.github.fetch_pr as fetch_pr_module
from app.github.fetch_pr import (
    GitHubRateLimitError,
    PrNotFoundError,
    fetch_pr,
)


def _pull_request_payload() -> dict:
    return {
        "title": "Add feature",
        "body": "Pull request description",
        "user": {"login": "contributor"},
        "base": {"ref": "main"},
        "head": {"ref": "feature"},
    }


def _changed_file(filename: str, patch: str | None = "@@ -1 +1 @@") -> dict:
    file_data = {
        "filename": filename,
        "status": "modified",
        "additions": 1,
        "deletions": 1,
    }
    if patch is not None:
        file_data["patch"] = patch
    return file_data


def _mock_api(
    monkeypatch: pytest.MonkeyPatch,
    handler: Callable[[httpx.Request], httpx.Response],
) -> list[httpx.Request]:
    requests: list[httpx.Request] = []
    original_client = httpx.AsyncClient

    def mock_client(*, timeout: float, headers: dict[str, str]) -> httpx.AsyncClient:
        def capture_request(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            return handler(request)

        return original_client(
            timeout=timeout,
            headers=headers,
            transport=httpx.MockTransport(capture_request),
        )

    monkeypatch.setattr(fetch_pr_module.httpx, "AsyncClient", mock_client)
    return requests


def _json_response(request: httpx.Request, payload: object) -> httpx.Response:
    return httpx.Response(200, json=payload, request=request)


@pytest.mark.asyncio
async def test_fetch_pr_returns_metadata_files_and_uses_pagination(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/files"):
            assert request.url.params["per_page"] == "100"
            page = request.url.params["page"]
            return _json_response(
                request,
                (
                    [
                        _changed_file(f"src/module-{index}.py")
                        for index in range(100)
                    ]
                    if page == "1"
                    else [_changed_file("src/module-100.py")]
                ),
            )
        return _json_response(request, _pull_request_payload())

    requests = _mock_api(monkeypatch, handler)
    monkeypatch.setattr(
        fetch_pr_module, "settings", SimpleNamespace(github_token="")
    )

    result = await fetch_pr("acme", "widget", 42)

    assert result.title == "Add feature"
    assert result.description == "Pull request description"
    assert result.author == "contributor"
    assert result.base_branch == "main"
    assert result.head_branch == "feature"
    assert len(result.files) == 101
    assert result.files[0].filename == "src/module-0.py"
    assert result.files[-1].filename == "src/module-100.py"
    assert result.truncated is False
    assert len(requests) == 3
    assert all("Authorization" not in request.headers for request in requests)


@pytest.mark.asyncio
async def test_fetch_pr_sends_bearer_token_when_configured(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/files"):
            return _json_response(request, [])
        return _json_response(request, _pull_request_payload())

    requests = _mock_api(monkeypatch, handler)
    monkeypatch.setattr(
        fetch_pr_module, "settings", SimpleNamespace(github_token="test-token")
    )

    await fetch_pr("acme", "widget", 42)

    assert requests[0].headers["Authorization"] == "Bearer test-token"


@pytest.mark.asyncio
async def test_fetch_pr_raises_not_found_for_missing_pull_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            404,
            json={"message": "Not Found"},
            request=request,
        )

    _mock_api(monkeypatch, handler)

    with pytest.raises(PrNotFoundError, match="Not Found"):
        await fetch_pr("acme", "widget", 404)


@pytest.mark.asyncio
async def test_fetch_pr_raises_rate_limit_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            403,
            json={"message": "API rate limit exceeded"},
            headers={"X-RateLimit-Limit": "60", "X-RateLimit-Remaining": "0"},
            request=request,
        )

    _mock_api(monkeypatch, handler)

    with pytest.raises(GitHubRateLimitError, match="rate limit"):
        await fetch_pr("acme", "widget", 42)


@pytest.mark.asyncio
async def test_fetch_pr_keeps_skipped_files_for_coverage_and_excludes_generated_paths(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/files"):
            return _json_response(
                request,
                [
                    _changed_file("package-lock.json"),
                    _changed_file("nested/yarn.lock"),
                    _changed_file("node_modules/pkg/index.js"),
                    _changed_file("dist/bundle.js"),
                    _changed_file("assets/image.png", patch=None),
                    _changed_file("src/keep.py"),
                ],
            )
        return _json_response(request, _pull_request_payload())

    _mock_api(monkeypatch, handler)

    result = await fetch_pr("acme", "widget", 42)

    assert [file.filename for file in result.files] == [
        "package-lock.json",
        "nested/yarn.lock",
        "assets/image.png",
        "src/keep.py",
    ]
    assert result.files[0].patch is None
    assert result.files[1].patch is None
    assert result.files[2].patch is None


@pytest.mark.asyncio
async def test_fetch_pr_caps_total_patch_size_and_marks_report_truncated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/files"):
            return _json_response(
                request,
                [
                    _changed_file("src/first.py", "a" * 40_000),
                    _changed_file("src/second.py", "b" * 30_000),
                ],
            )
        return _json_response(request, _pull_request_payload())

    _mock_api(monkeypatch, handler)

    result = await fetch_pr("acme", "widget", 42)

    assert [len(file.patch or "") for file in result.files] == [40_000, 20_000]
    assert result.truncated is True
