import html
from collections.abc import Mapping
from typing import Any

from anthropic import (
    APIError as AnthropicAPIError,
    AsyncAnthropic,
    AuthenticationError,
    PermissionDeniedError,
    RateLimitError,
)
from pydantic import ValidationError

from app.config import settings
from app.llm.errors import LLMAuthError, LLMError, LLMOutputError, LLMRateLimitError
from app.llm.prompts import SYSTEM_PROMPT, build_user_prompt
from app.llm.schema import LLM_REVIEW_JSON_SCHEMA, LLMReview
from app.models import Finding, PullRequestData

_REQUEST_TIMEOUT_SECONDS = 60.0
_MAX_VALIDATION_ERROR_CHARS = 2_000


def _value(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


async def _request_review(client: Any, user_prompt: str) -> Any:
    try:
        return await client.messages.create(
            model=settings.anthropic_model,
            max_tokens=settings.llm_max_tokens,
            system=SYSTEM_PROMPT,
            messages=[{"role": "user", "content": user_prompt}],
            tools=[
                {
                    "name": "submit_review",
                    "description": "Submit the structured pull request review.",
                    "input_schema": LLM_REVIEW_JSON_SCHEMA,
                }
            ],
            tool_choice={"type": "tool", "name": "submit_review"},
            timeout=_REQUEST_TIMEOUT_SECONDS,
        )
    except (AuthenticationError, PermissionDeniedError) as exc:
        raise LLMAuthError(
            "Anthropic authentication failed; check ANTHROPIC_API_KEY."
        ) from exc
    except RateLimitError as exc:
        raise LLMRateLimitError("Anthropic rate limit exceeded.") from exc
    except AnthropicAPIError as exc:
        raise LLMError(
            f"Anthropic API request failed ({type(exc).__name__})."
        ) from exc


def _parse_review(response: Any) -> LLMReview:
    for block in _value(response, "content", []) or []:
        if (
            _value(block, "type") == "tool_use"
            and _value(block, "name") == "submit_review"
        ):
            return LLMReview.model_validate(_value(block, "input"))
    raise ValueError("Response did not contain a submit_review tool input.")


def _usage(response: Any) -> dict[str, int]:
    usage = _value(response, "usage", {})
    return {
        "input_tokens": int(_value(usage, "input_tokens", 0) or 0),
        "output_tokens": int(_value(usage, "output_tokens", 0) or 0),
    }


async def _review_with_client(
    client: Any,
    pr: PullRequestData,
    rule_findings: list[Finding],
) -> tuple[LLMReview, dict[str, int]]:
    user_prompt = build_user_prompt(pr, rule_findings)
    first_response = await _request_review(client, user_prompt)
    usage = _usage(first_response)

    try:
        review = _parse_review(first_response)
    except (ValidationError, TypeError, ValueError) as first_error:
        validation_error = str(first_error)[:_MAX_VALIDATION_ERROR_CHARS]
        retry_prompt = (
            user_prompt
            + "\n<validation_error>"
            + html.escape(validation_error, quote=False)
            + "</validation_error>\n"
            + "The previous tool input did not validate. Correct it and submit "
            + "a complete review using submit_review."
        )
        retry_response = await _request_review(client, retry_prompt)
        retry_usage = _usage(retry_response)
        usage["input_tokens"] += retry_usage["input_tokens"]
        usage["output_tokens"] += retry_usage["output_tokens"]
        try:
            review = _parse_review(retry_response)
        except (ValidationError, TypeError, ValueError) as retry_error:
            raise LLMOutputError(
                "Anthropic returned invalid structured review output after one retry."
            ) from retry_error

    return review, usage


async def review_with_anthropic(
    pr: PullRequestData,
    rule_findings: list[Finding],
    client: Any = None,
) -> tuple[LLMReview, dict[str, int]]:
    if client is not None:
        return await _review_with_client(client, pr, rule_findings)

    if not settings.anthropic_api_key.strip():
        raise LLMAuthError("ANTHROPIC_API_KEY is required to review a pull request.")

    async with AsyncAnthropic(
        api_key=settings.anthropic_api_key,
        timeout=_REQUEST_TIMEOUT_SECONDS,
    ) as anthropic_client:
        return await _review_with_client(anthropic_client, pr, rule_findings)
