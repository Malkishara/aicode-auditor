import re

from app.checks.coverage import is_binary_file, is_lockfile
from app.checks.diff_utils import is_comment_line, iter_added_lines
from app.checks.path_utils import is_test_path, matches_ignore_paths
from app.models import ChangedFile, Finding, Severity

_SPECIFIC_SECRET_PATTERNS = (
    ("aws_access_key", re.compile(r"\bAKIA[A-Z0-9]{16}\b"), "Possible AWS access key"),
    (
        "github_token",
        re.compile(r"\b(?:ghp_|gho_|github_pat_)[A-Za-z0-9_]{12,}\b"),
        "Possible GitHub token",
    ),
    (
        "model_api_key",
        re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{16,}\b"),
        "Possible Anthropic or OpenAI API key",
    ),
    (
        "slack_token",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
        "Possible Slack token",
    ),
    (
        "private_key_header",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
        "Private key header",
    ),
)
_GENERIC_ASSIGNMENT = re.compile(
    r"""(?i)\b(?:password|secret|api[_-]?key|token)\b\s*[:=]\s*"""
    r"""(?P<quote>['"])(?P<value>[^'"]{8,})(?P=quote)"""
)
_PLACEHOLDERS = ("your_key_here", "xxxx", "changeme", "example")


def _is_placeholder(value: str) -> bool:
    lowered = value.lower()
    return (
        any(placeholder in lowered for placeholder in _PLACEHOLDERS)
        or bool(re.search(r"<[^>]*>|\$\{[^}]*\}", value))
    )


def _mask(value: str) -> str:
    if len(value) <= 8:
        return value[:2] + "****"
    return value[:4] + "****" + value[-4:]


def _finding(
    file: str,
    line: int,
    rule_id: str,
    title: str,
    safe_snippet: str,
    severity: Severity,
) -> Finding:
    return Finding(
        id=f"{rule_id}:{file}:{line}",
        category="secret",
        severity=severity,
        title=title,
        description="A credential-like value was added in this change.",
        file=file,
        line=line,
        snippet=safe_snippet,
        suggestion="Remove the value and load the credential from a secure environment or secret store.",
        source="rule",
    )


_TEST_SEVERITY = {
    Severity.CRITICAL: Severity.HIGH,
    Severity.HIGH: Severity.MEDIUM,
    Severity.MEDIUM: Severity.LOW,
    Severity.LOW: Severity.INFO,
    Severity.INFO: Severity.INFO,
}


def check_secrets(
    files: list[ChangedFile],
    ignore_paths: list[str] | None = None,
) -> list[Finding]:
    findings: list[Finding] = []

    for changed_file in files:
        if (
            matches_ignore_paths(changed_file.filename, ignore_paths)
            or is_lockfile(changed_file.filename)
            or is_binary_file(changed_file.filename)
            or not changed_file.patch
        ):
            continue

        test_file = is_test_path(changed_file.filename)
        for line_number, added_line in iter_added_lines(changed_file.patch):
            if is_comment_line(added_line) or re.search(
                r"\bos\.environ\b|\bprocess\.env\b|\bos\.getenv\s*\(", added_line
            ):
                continue

            secret_matches: list[tuple[int, int, str, str, str, Severity]] = []
            for rule_id, pattern, title in _SPECIFIC_SECRET_PATTERNS:
                for match in pattern.finditer(added_line):
                    if not _is_placeholder(match.group()):
                        secret_matches.append(
                            (
                                match.start(),
                                match.end(),
                                match.group(),
                                rule_id,
                                title,
                                Severity.CRITICAL,
                            )
                        )

            for assignment in _GENERIC_ASSIGNMENT.finditer(added_line):
                secret = assignment.group("value")
                if _is_placeholder(secret):
                    continue
                start = assignment.start("value")
                end = assignment.end("value")
                if any(
                    start < existing_end and end > existing_start
                    for existing_start, existing_end, *_ in secret_matches
                ):
                    continue
                secret_matches.append(
                    (
                        start,
                        end,
                        secret,
                        "generic_secret",
                        "Possible hardcoded secret",
                        Severity.HIGH,
                    )
                )

            if not secret_matches:
                continue

            masked_line = added_line
            for start, end, secret, *_ in sorted(
                secret_matches, key=lambda match: match[0], reverse=True
            ):
                masked_line = masked_line[:start] + _mask(secret) + masked_line[end:]

            for start, _, _, rule_id, title, severity in secret_matches:
                if test_file:
                    severity = _TEST_SEVERITY[severity]
                    title += " (test file)"
                findings.append(
                    _finding(
                        changed_file.filename,
                        line_number,
                        f"{rule_id}:{start}",
                        title,
                        masked_line,
                        severity,
                    )
                )

    return findings
