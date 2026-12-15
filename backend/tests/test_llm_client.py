from types import SimpleNamespace

import pytest

import app.llm.client as llm_client
import app.llm.providers.anthropic_provider as anthropic_provider
from app.config import Settings
from app.llm.client import LLMAuthError, LLMOutputError, review_pr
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


def _response(payload: dict[str, object]) -> SimpleNamespace:
    return SimpleNamespace(
        content=[
            SimpleNamespace(
                type="tool_use",
                name="submit_review",
                input=payload,
            )
        ],
        usage=SimpleNamespace(input_tokens=12, output_tokens=7),
    )


class _FakeMessages:
    def __init__(self, responses: list[SimpleNamespace]) -> None:
        self.responses = responses
        self.calls: list[dict[str, object]] = []

    async def create(self, **kwargs: object) -> SimpleNamespace:
        self.calls.append(kwargs)
        return self.responses.pop(0)


class _FakeClient:
    def __init__(self, responses: list[SimpleNamespace]) -> None:
        self.messages = _FakeMessages(responses)


@pytest.fixture(autouse=True)
def _use_anthropic_provider(monkeypatch: pytest.MonkeyPatch) -> None:
    settings = Settings(llm_provider="anthropic", anthropic_api_key="")
    monkeypatch.setattr(llm_client, "settings", settings)
    monkeypatch.setattr(anthropic_provider, "settings", settings)


@pytest.mark.asyncio
async def test_valid_tool_output_is_parsed_with_usage() -> None:
    fake = _FakeClient([_response({"summary": "A concise review.", "findings": [_finding()]})])

    review = await review_pr(_pr(), client=fake)

    assert review.summary == "A concise review."
    assert len(review.findings) == 1
    assert review.token_usage == {"input_tokens": 12, "output_tokens": 7}
    request = fake.messages.calls[0]
    assert request["tool_choice"] == {"type": "tool", "name": "submit_review"}
    assert request["timeout"] == 60.0


@pytest.mark.asyncio
async def test_finding_basename_matches_unique_changed_file() -> None:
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
    fake = _FakeClient(
        [_response({"summary": "A concise review.", "findings": [_finding(file="app.py")]})]
    )

    review = await review_pr(pr, client=fake)

    assert len(review.findings) == 1
    assert review.findings[0].file == "src/app.py"
    assert review.findings_dropped_by_reason == {}


@pytest.mark.asyncio
async def test_missing_or_unmatched_file_uses_the_only_changed_file() -> None:
    missing_file = _finding()
    del missing_file["file"]
    fake = _FakeClient(
        [
            _response(
                {
                    "summary": "A concise review.",
                    "findings": [
                        missing_file,
                        _finding(file="unmatched.py"),
                    ],
                }
            )
        ]
    )

    review = await review_pr(_pr(), client=fake)

    assert [finding.file for finding in review.findings] == [
        "src/app.py",
        "src/app.py",
    ]
    assert review.findings_dropped_by_reason == {}


@pytest.mark.asyncio
async def test_invalid_output_is_retried_once_then_raises() -> None:
    invalid = {"summary": "Bad output", "findings": [_finding(confidence=2.0)]}
    fake = _FakeClient([_response(invalid), _response(invalid)])

    with pytest.raises(LLMOutputError):
        await review_pr(_pr(), client=fake)

    assert len(fake.messages.calls) == 2
    retry_prompt = fake.messages.calls[1]["messages"][0]["content"]
    assert "<validation_error>" in retry_prompt


@pytest.mark.asyncio
async def test_unknown_file_findings_are_dropped_and_counted() -> None:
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
    fake = _FakeClient(
        [
            _response(
                {
                    "summary": "Review complete.",
                    "findings": [_finding(file="src/other.py")],
                }
            )
        ]
    )

    review = await review_pr(pr, client=fake)

    assert review.findings == []
    assert review.findings_dropped_by_reason == {"unknown_file": 1}


@pytest.mark.asyncio
async def test_low_confidence_findings_are_dropped() -> None:
    fake = _FakeClient(
        [_response({"summary": "Review complete.", "findings": [_finding(confidence=0.49)]})]
    )

    review = await review_pr(_pr(), client=fake)

    assert review.findings == []
    assert review.findings_dropped_by_reason == {"low_confidence": 1}


@pytest.mark.asyncio
async def test_minimum_confidence_is_configurable(monkeypatch: pytest.MonkeyPatch) -> None:
    settings = Settings(
        llm_provider="anthropic",
        anthropic_api_key="",
        llm_min_confidence=0.8,
    )
    monkeypatch.setattr(llm_client, "settings", settings)
    monkeypatch.setattr(anthropic_provider, "settings", settings)
    fake = _FakeClient(
        [
            _response(
                {
                    "summary": "Review complete.",
                    "findings": [
                        _finding(confidence=0.79),
                        _finding(confidence=0.8),
                    ],
                }
            )
        ]
    )

    review = await review_pr(_pr(), client=fake)

    assert [finding.confidence for finding in review.findings] == [0.8]


def test_default_minimum_confidence_is_point_six(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("LLM_MIN_CONFIDENCE", raising=False)

    assert Settings().llm_min_confidence == 0.6


@pytest.mark.asyncio
async def test_missing_api_key_raises_auth_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        llm_client,
        "settings",
        Settings(llm_provider="anthropic", anthropic_api_key=""),
    )
    monkeypatch.setattr(
        anthropic_provider,
        "settings",
        Settings(llm_provider="anthropic", anthropic_api_key=""),
    )

    with pytest.raises(LLMAuthError):
        await review_pr(_pr())
