import logging
import posixpath
from typing import Any

from app.config import settings
from app.llm.errors import LLMAuthError, LLMError, LLMOutputError, LLMRateLimitError
from app.llm.providers.anthropic_provider import review_with_anthropic
from app.llm.providers.ollama_provider import review_with_ollama
from app.llm.schema import LLMFinding, LLMReview
from app.models import PullRequestData

__all__ = [
    "LLMAuthError",
    "LLMError",
    "LLMOutputError",
    "LLMRateLimitError",
    "review_pr",
]

_LOGGER = logging.getLogger(__name__)


def _normalize_path(path: str) -> str:
    return posixpath.normpath(path.replace("\\", "/"))


def _resolve_changed_file(file: str, changed_files: list[str]) -> str | None:
    normalized_files = {
        _normalize_path(changed_file): changed_file for changed_file in changed_files
    }
    normalized_finding_file = _normalize_path(file) if file else ""
    exact_match = normalized_files.get(normalized_finding_file)
    if exact_match is not None:
        return exact_match

    basename = normalized_finding_file.rsplit("/", 1)[-1]
    basename_matches = [
        changed_file
        for normalized, changed_file in normalized_files.items()
        if basename and normalized.rsplit("/", 1)[-1] == basename
    ]
    if len(basename_matches) == 1:
        return basename_matches[0]
    if len(changed_files) == 1:
        return changed_files[0]
    return None


def _filter_findings(review: LLMReview, changed_files: list[str]) -> LLMReview:
    filtered: list[LLMFinding] = []
    unknown_file_dropped = 0
    low_confidence_dropped = 0
    for finding in review.findings:
        matched_file = _resolve_changed_file(finding.file, changed_files)
        if matched_file is None:
            unknown_file_dropped += 1
            continue
        confidence = min(1.0, max(0.0, finding.confidence))
        if confidence < settings.llm_min_confidence:
            low_confidence_dropped += 1
            continue
        filtered.append(
            finding.model_copy(update={"file": matched_file, "confidence": confidence})
        )

    _LOGGER.debug(
        "LLM finding filters dropped unknown_file=%d low_confidence=%d",
        unknown_file_dropped,
        low_confidence_dropped,
    )
    filtered_review = review.model_copy(update={"findings": filtered})
    filtered_review._findings_dropped_by_reason = {
        reason: count
        for reason, count in (
            ("unknown_file", unknown_file_dropped),
            ("low_confidence", low_confidence_dropped),
        )
        if count
    }
    return filtered_review


async def review_pr(
    pr: PullRequestData,
    client: Any = None,
) -> LLMReview:
    provider = settings.llm_provider.strip().lower()
    if provider == "anthropic":
        review, usage = await review_with_anthropic(pr, client)
    elif provider == "ollama":
        review, usage = await review_with_ollama(pr, client)
    else:
        raise LLMError(
            f"Unsupported LLM_PROVIDER {settings.llm_provider!r}; "
            "expected 'ollama' or 'anthropic'."
        )

    review = _filter_findings(
        review,
        list(dict.fromkeys(changed_file.filename for changed_file in pr.files)),
    )
    review._token_usage = usage
    return review
