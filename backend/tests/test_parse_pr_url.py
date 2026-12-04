import pytest

from app.github.parse_pr_url import parse_pr_url


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://github.com/acme/widget/pull/42", ("acme", "widget", 42)),
        ("https://github.com/acme/widget/pull/42/", ("acme", "widget", 42)),
        ("https://github.com/acme/widget/pull/42/files", ("acme", "widget", 42)),
        (
            "https://github.com/acme/widget/pull/42/commits",
            ("acme", "widget", 42),
        ),
        (
            "https://github.com/acme/widget/pull/42?tab=files#review",
            ("acme", "widget", 42),
        ),
        (
            "https://github.com/acme/widget/pull/42/files/?page=2",
            ("acme", "widget", 42),
        ),
        ("https://github.com/acme/widget/pull/9001#issuecomment-1", ("acme", "widget", 9001)),
    ],
)
def test_parse_valid_pull_request_urls(
    url: str, expected: tuple[str, str, int]
) -> None:
    assert parse_pr_url(url) == expected


@pytest.mark.parametrize(
    "url",
    [
        "",
        "   ",
        "https://gitlab.com/acme/widget/pull/42",
        "http://github.com/acme/widget/pull/42",
        "https://github.com/acme/widget/issues/42",
        "https://github.com/acme/widget/pull/",
        "https://github.com/acme/widget/pull/not-a-number",
        "https://github.com/acme/widget/pull/0",
        "https://github.com.evil.example/acme/widget/pull/42",
        "https://github.com/acme/widget/pull/42/unknown",
    ],
)
def test_parse_invalid_pull_request_urls(url: str) -> None:
    with pytest.raises(ValueError, match="must not be empty|must use|must point"):
        parse_pr_url(url)
