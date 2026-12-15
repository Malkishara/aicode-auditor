import json

import httpx
import pytest

import app.llm.client as llm_client
import app.llm.providers.ollama_provider as ollama_provider
from app.config import Settings
from app.llm.client import LLMError, LLMOutputError, review_pr
from app.models import ChangedFile, PullRequestData


def _pr() -> PullRequestData:
    return PullRequestData(
        title="Review title",
        description="",
        author="author",
        base_branch="main",
        head_branch="feature",
        files=[
            ChangedFile(
                filename="src/app.py",
                status="modified",
                additions=1,
                deletions=0,
                patch="+value = user_input\n",
            )
        ],
    )


def _finding(
    file: str = "src/app.py",
    confidence: float = 0.9,
) -> dict[str, object]:
    return {
        "file": file,
        "line": 1,
        "category": "logic",
        "severity": "medium",
        "title": "Missing validation",
        "description": "The value is used without validating its format.",
        "suggestion": "Validate the input before using it.",
        "confidence": confidence,
    }


def _response(
    findings: list[dict[str, object]],
    summary: str = "A concise review.",
    content: str | None = None,
) -> httpx.Response:
    if content is None:
        content = json.dumps({"summary": summary, "findings": findings})
    return httpx.Response(
        200,
        json={
            "message": {"content": content},
            "prompt_eval_count": 24,
            "eval_count": 8,
        },
    )


@pytest.fixture
def ollama_settings(monkeypatch: pytest.MonkeyPatch) -> Settings:
    settings = Settings(
        llm_provider="ollama",
        ollama_base_url="http://localhost:11434",
        ollama_model="test-model",
        ollama_num_ctx=4096,
        ollama_timeout_seconds=1,
    )
    monkeypatch.setattr(llm_client, "settings", settings)
    monkeypatch.setattr(ollama_provider, "settings", settings)
    return settings


def _client(handler: httpx.AsyncBaseTransport) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=handler)


@pytest.mark.asyncio
async def test_valid_response_parsed_and_request_has_expected_options(
    ollama_settings: Settings,
) -> None:
    requests: list[httpx.Request] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return _response([_finding()])

    async with _client(httpx.MockTransport(handler)) as client:
        review = await review_pr(_pr(), client=client)

    assert review.summary == "A concise review."
    assert len(review.findings) == 1
    assert review.token_usage == {"input_tokens": 24, "output_tokens": 8}
    body = json.loads(requests[0].content)
    assert body["model"] == ollama_settings.ollama_model
    assert body["stream"] is False
    assert body["format"]["title"] == "LLMReview"
    assert body["options"] == {"num_ctx": 4096, "temperature": 0}
    assert body["messages"][0]["role"] == "system"
    assert "Respond only with JSON that matches the schema." in body["messages"][0]["content"]


@pytest.mark.asyncio
async def test_invalid_json_retries_once_then_raises(
    ollama_settings: Settings,
) -> None:
    requests: list[httpx.Request] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return _response([], content="not valid JSON")

    async with _client(httpx.MockTransport(handler)) as client:
        with pytest.raises(LLMOutputError):
            await review_pr(_pr(), client=client)

    assert len(requests) == 2
    retry_body = json.loads(requests[1].content)
    assert "<validation_error>" in retry_body["messages"][1]["content"]


@pytest.mark.asyncio
async def test_connection_error_explains_how_to_start_ollama(
    ollama_settings: Settings,
) -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    async with _client(httpx.MockTransport(handler)) as client:
        with pytest.raises(LLMError, match="Ollama is not running"):
            await review_pr(_pr(), client=client)


@pytest.mark.asyncio
async def test_timeout_error_is_clear(ollama_settings: Settings) -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    async with _client(httpx.MockTransport(handler)) as client:
        with pytest.raises(LLMError, match="timed out after 1 seconds"):
            await review_pr(_pr(), client=client)


@pytest.mark.asyncio
async def test_404_explains_how_to_pull_the_model(
    ollama_settings: Settings,
) -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, request=request)

    async with _client(httpx.MockTransport(handler)) as client:
        with pytest.raises(LLMError, match="ollama pull"):
            await review_pr(_pr(), client=client)


@pytest.mark.asyncio
async def test_unknown_file_and_low_confidence_findings_are_dropped(
    ollama_settings: Settings,
) -> None:
    pr = _pr()
    pr.files.append(
        ChangedFile(
            filename="docs/readme.md",
            status="modified",
            additions=1,
            deletions=0,
            patch="+Notes\n",
        )
    )

    async def handler(request: httpx.Request) -> httpx.Response:
        return _response(
            [
                _finding(file="src/other.py"),
                _finding(confidence=0.49),
            ]
        )

    async with _client(httpx.MockTransport(handler)) as client:
        review = await review_pr(pr, client=client)

    assert review.findings == []
    assert review.findings_dropped_by_reason == {
        "unknown_file": 1,
        "low_confidence": 1,
    }
