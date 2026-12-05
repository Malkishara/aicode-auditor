import pytest
from pydantic import ValidationError

from app.llm.schema import LLMFinding, LLMReview, LLM_REVIEW_JSON_SCHEMA
from app.models import Severity


def _finding_payload() -> dict[str, object]:
    return {
        "file": "src/app.py",
        "line": 12,
        "category": "security",
        "severity": "high",
        "title": "Unvalidated redirect",
        "description": "The redirect target is taken directly from user input.",
        "suggestion": "Validate the target against an allowlist.",
        "confidence": 0.9,
    }


def test_llm_review_accepts_valid_payload_and_exports_schema() -> None:
    review = LLMReview.model_validate(
        {"summary": "One concrete issue found.", "findings": [_finding_payload()]}
    )

    assert review.findings[0].severity == Severity.HIGH
    assert isinstance(LLMFinding.model_json_schema(), dict)
    assert LLM_REVIEW_JSON_SCHEMA["title"] == "LLMReview"


@pytest.mark.parametrize(
    "updates",
    [
        {"category": "style"},
        {"severity": "urgent"},
        {"confidence": 1.1},
    ],
)
def test_llm_finding_rejects_invalid_values(updates: dict[str, object]) -> None:
    payload = {**_finding_payload(), **updates}

    with pytest.raises(ValidationError):
        LLMFinding.model_validate(payload)


def test_llm_review_rejects_summary_over_400_characters() -> None:
    with pytest.raises(ValidationError):
        LLMReview(summary="x" * 401, findings=[])
