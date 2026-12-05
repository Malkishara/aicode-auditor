import html
import json

import httpx
from pydantic import ValidationError

from app.config import settings
from app.llm.errors import LLMError, LLMOutputError
from app.llm.prompts import OLLAMA_SYSTEM_PROMPT, build_user_prompt
from app.llm.schema import LLMReview
from app.models import Finding, PullRequestData

_MAX_VALIDATION_ERROR_CHARS = 2_000


def _request_body(user_prompt: str) -> dict[str, object]:
    return {
        "model": settings.ollama_model,
        "messages": [
            {"role": "system", "content": OLLAMA_SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ],
        "stream": False,
        "format": LLMReview.model_json_schema(),
        "options": {
            "num_ctx": settings.ollama_num_ctx,
            "temperature": 0,
        },
    }


def _usage(body: dict[str, object]) -> dict[str, int]:
    return {
        "input_tokens": int(body.get("prompt_eval_count", 0) or 0),
        "output_tokens": int(body.get("eval_count", 0) or 0),
    }


def _parse_review(body: object) -> LLMReview:
    if not isinstance(body, dict):
        raise ValueError("Ollama response must be a JSON object.")
    message = body.get("message")
    if not isinstance(message, dict) or not isinstance(message.get("content"), str):
        raise ValueError("Ollama response did not contain message.content.")
    parsed_content = json.loads(message["content"])
    return LLMReview.model_validate(parsed_content)


async def _post_chat(
    client: httpx.AsyncClient,
    user_prompt: str,
) -> dict[str, object]:
    url = f"{settings.ollama_base_url.rstrip('/')}/api/chat"
    try:
        response = await client.post(
            url,
            json=_request_body(user_prompt),
            timeout=settings.ollama_timeout_seconds,
        )
    except httpx.TimeoutException as exc:
        raise LLMError(
            f"Ollama request timed out after {settings.ollama_timeout_seconds:g} seconds."
        ) from exc
    except httpx.ConnectError as exc:
        raise LLMError(
            "Ollama is not running. Start it and run: ollama pull <model>"
        ) from exc
    except httpx.HTTPError as exc:
        raise LLMError(f"Ollama request failed ({type(exc).__name__}).") from exc

    if response.status_code == 404:
        raise LLMError("Model not found. Run: ollama pull <model>")
    try:
        response.raise_for_status()
    except httpx.HTTPStatusError as exc:
        raise LLMError(
            f"Ollama request failed with HTTP {response.status_code}."
        ) from exc
    try:
        body = response.json()
    except ValueError as exc:
        raise LLMError("Ollama returned an invalid response body.") from exc
    if not isinstance(body, dict):
        raise LLMError("Ollama returned an invalid response body.")
    return body


async def _review_with_client(
    client: httpx.AsyncClient,
    pr: PullRequestData,
    rule_findings: list[Finding],
) -> tuple[LLMReview, dict[str, int]]:
    user_prompt = build_user_prompt(pr, rule_findings)
    first_body = await _post_chat(client, user_prompt)
    usage = _usage(first_body)

    try:
        review = _parse_review(first_body)
    except (ValidationError, TypeError, ValueError) as first_error:
        validation_error = str(first_error)[:_MAX_VALIDATION_ERROR_CHARS]
        retry_prompt = (
            user_prompt
            + "\n<validation_error>"
            + html.escape(validation_error, quote=False)
            + "</validation_error>\n"
            + "The previous response did not validate. Correct it and return "
            + "a complete JSON review matching the schema."
        )
        retry_body = await _post_chat(client, retry_prompt)
        retry_usage = _usage(retry_body)
        usage["input_tokens"] += retry_usage["input_tokens"]
        usage["output_tokens"] += retry_usage["output_tokens"]
        try:
            review = _parse_review(retry_body)
        except (ValidationError, TypeError, ValueError) as retry_error:
            raise LLMOutputError(
                "Ollama returned invalid structured review output after one retry."
            ) from retry_error

    return review, usage


async def review_with_ollama(
    pr: PullRequestData,
    rule_findings: list[Finding],
    client: httpx.AsyncClient | None = None,
) -> tuple[LLMReview, dict[str, int]]:
    if client is not None:
        return await _review_with_client(client, pr, rule_findings)

    async with httpx.AsyncClient(
        timeout=settings.ollama_timeout_seconds
    ) as ollama_client:
        return await _review_with_client(ollama_client, pr, rule_findings)
