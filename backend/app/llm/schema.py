from typing import Literal

from pydantic import BaseModel, Field, PrivateAttr

from app.models import Severity


class LLMFinding(BaseModel):
    file: str
    line: int | None = None
    category: Literal[
        "security",
        "hallucination",
        "error_handling",
        "logic",
        "deprecated_api",
        "maintainability",
    ]
    severity: Severity
    title: str
    description: str
    suggestion: str
    confidence: float = Field(ge=0.0, le=1.0)


class LLMReview(BaseModel):
    summary: str = Field(max_length=400)
    findings: list[LLMFinding] = Field(default_factory=list, max_length=10)

    _token_usage: dict[str, int] | None = PrivateAttr(default=None)

    @property
    def token_usage(self) -> dict[str, int] | None:
        return self._token_usage


LLM_REVIEW_JSON_SCHEMA = LLMReview.model_json_schema()
