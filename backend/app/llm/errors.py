class LLMError(Exception):
    """Base error for a failed LLM review."""


class LLMOutputError(LLMError):
    """Raised when a provider returns invalid structured review output."""


class LLMAuthError(LLMError):
    """Raised when the Anthropic API key is missing or rejected."""


class LLMRateLimitError(LLMError):
    """Raised when Anthropic rate-limits the request."""
