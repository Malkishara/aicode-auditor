from typing import Any

from app.config import settings
from app.llm.errors import LLMAuthError, LLMError, LLMOutputError, LLMRateLimitError
from app.llm.providers.anthropic_provider import review_with_anthropic
from app.llm.providers.ollama_provider import review_with_ollama
from app.llm.schema import LLMFinding, LLMReview
from app.models import Finding, PullRequestData

__all__ = [
    "LLMAuthError",
    "LLMError",
    "LLMOutputError",
    "LLMRateLimitError",
    "review_pr",
]


def _filter_findings(review: LLMReview, changed_files: set[str]) -> LLMReview:
    filtered: list[LLMFinding] = []
    for finding in review.findings:
        if finding.file not in changed_files:
            continue
        confidence = min(1.0, max(0.0, finding.confidence))
        if confidence < settings.llm_min_confidence:
            continue
        filtered.append(finding.model_copy(update={"confidence": confidence}))
    return review.model_copy(update={"findings": filtered})


async def review_pr(
    pr: PullRequestData,
    rule_findings: list[Finding],
    client: Any = None,
) -> LLMReview:
    provider = settings.llm_provider.strip().lower()
    if provider == "anthropic":
        review, usage = await review_with_anthropic(pr, rule_findings, client)
    elif provider == "ollama":
        review, usage = await review_with_ollama(pr, rule_findings, client)
    else:
        raise LLMError(
            f"Unsupported LLM_PROVIDER {settings.llm_provider!r}; "
            "expected 'ollama' or 'anthropic'."
        )

    review = _filter_findings(review, {changed_file.filename for changed_file in pr.files})
    review._token_usage = usage
    return review
