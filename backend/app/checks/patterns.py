import re
from dataclasses import dataclass

from app.checks.diff_utils import iter_added_lines
from app.checks.path_utils import is_test_path, matches_ignore_paths
from app.models import ChangedFile, Finding, Severity


_SUPPORTED_LANGUAGES = frozenset({".py", ".js", ".ts", ".jsx", ".tsx"})


@dataclass(frozen=True)
class PatternRule:
    id: str
    regex: re.Pattern[str]
    languages: frozenset[str]
    severity: Severity
    title: str
    suggestion: str
    requires_yaml_unsafe_loader: bool = False


def _rule(
    rule_id: str,
    expression: str,
    severity: Severity,
    title: str,
    suggestion: str,
    *,
    flags: int = 0,
    requires_yaml_unsafe_loader: bool = False,
) -> PatternRule:
    return PatternRule(
        id=rule_id,
        regex=re.compile(expression, flags),
        languages=_SUPPORTED_LANGUAGES,
        severity=severity,
        title=title,
        suggestion=suggestion,
        requires_yaml_unsafe_loader=requires_yaml_unsafe_loader,
    )


_RULES = (
    _rule("eval_call", r"\beval\s*\(", Severity.HIGH, "Dynamic eval call", "Avoid evaluating dynamic input."),
    _rule("exec_call", r"\bexec\s*\(", Severity.HIGH, "Dynamic exec call", "Avoid executing dynamic input."),
    _rule("new_function", r"\bnew\s+Function\s*\(", Severity.HIGH, "Dynamic Function construction", "Avoid constructing executable code from strings."),
    _rule(
        "sql_concatenation",
        r"(?:(?=.*\b(?:SELECT|INSERT|UPDATE|DELETE)\b)(?=.*\+)|(?=.*\bf['\"])(?=.*\b(?:SELECT|INSERT|UPDATE|DELETE)\b)(?=.*\{))",
        Severity.HIGH,
        "SQL query built with string interpolation or concatenation",
        "Use parameterized queries instead of interpolating SQL values.",
        flags=re.IGNORECASE,
    ),
    _rule(
        "subprocess_shell",
        r"\bsubprocess\.\w+\s*\([^)]*\bshell\s*=\s*True",
        Severity.HIGH,
        "Subprocess invoked with shell=True",
        "Pass arguments as a list and avoid invoking a shell.",
        flags=re.IGNORECASE,
    ),
    _rule("os_system", r"\bos\.system\s*\(", Severity.HIGH, "os.system call", "Use a safer subprocess API with argument arrays."),
    _rule(
        "cors_allow_all",
        r"(?:\ballow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\]|\bAccess-Control-Allow-Origin\s*:\s*\*)",
        Severity.MEDIUM,
        "CORS allows all origins",
        "Restrict allowed origins to trusted sites.",
        flags=re.IGNORECASE,
    ),
    _rule(
        "tls_verify_disabled",
        r"\b(?:requests|httpx)\.\w+\s*\([^)]*\bverify\s*=\s*False",
        Severity.MEDIUM,
        "TLS certificate verification disabled",
        "Keep certificate verification enabled.",
        flags=re.IGNORECASE,
    ),
    _rule(
        "debug_server",
        r"\b(?:(?:app|application)\.run|uvicorn\.run)\s*\([^)]*\bdebug\s*=\s*True",
        Severity.MEDIUM,
        "Debug mode enabled for server",
        "Disable debug mode outside local development.",
        flags=re.IGNORECASE,
    ),
    _rule("bare_except", r"\bexcept\s*:", Severity.LOW, "Bare exception handler", "Catch only the expected exception types."),
    _rule(
        "exception_pass",
        r"\bexcept\s+Exception\s*:\s*pass\b",
        Severity.LOW,
        "Exception swallowed without handling",
        "Handle or log the exception instead of silently ignoring it.",
        flags=re.IGNORECASE,
    ),
    _rule("pickle_loads", r"\bpickle\.loads?\s*\(", Severity.HIGH, "Unsafe pickle deserialization", "Do not deserialize untrusted data with pickle."),
    _rule(
        "yaml_load",
        r"\byaml\.load\s*\(",
        Severity.HIGH,
        "Potentially unsafe YAML deserialization",
        "Use yaml.safe_load or specify SafeLoader.",
        requires_yaml_unsafe_loader=True,
    ),
    _rule("inner_html", r"\binnerHTML\s*=", Severity.MEDIUM, "HTML assigned through innerHTML", "Use safe text rendering or sanitize untrusted HTML."),
    _rule(
        "dangerously_set_inner_html",
        r"\bdangerouslySetInnerHTML\b",
        Severity.MEDIUM,
        "Dangerous HTML rendering",
        "Avoid rendering untrusted HTML or sanitize it first.",
    ),
)


_TEST_SEVERITY = {
    Severity.CRITICAL: Severity.HIGH,
    Severity.HIGH: Severity.MEDIUM,
    Severity.MEDIUM: Severity.LOW,
    Severity.LOW: Severity.INFO,
    Severity.INFO: Severity.INFO,
}
_RULE_DEFINITION_LINE = re.compile(
    r"""^\s*(?:_RULES\s*=|_rule\s*\(|PatternRule\b|regex\s*=|re\.compile\s*\(|r['"])"""
)


def _is_own_rule_definition(path: str, line: str) -> bool:
    normalized_path = path.replace("\\", "/").lower()
    return normalized_path.startswith("backend/app/checks/") and bool(
        _RULE_DEFINITION_LINE.search(line)
    )


def check_patterns(
    files: list[ChangedFile],
    ignore_paths: list[str] | None = None,
) -> list[Finding]:
    findings: list[Finding] = []

    for changed_file in files:
        extension = "." + changed_file.filename.rsplit(".", 1)[-1].lower() if "." in changed_file.filename else ""
        if (
            matches_ignore_paths(changed_file.filename, ignore_paths)
            or extension not in _SUPPORTED_LANGUAGES
            or not changed_file.patch
        ):
            continue

        test_file = is_test_path(changed_file.filename)
        for line_number, added_line in iter_added_lines(changed_file.patch):
            if _is_own_rule_definition(changed_file.filename, added_line):
                continue
            for rule in _RULES:
                if extension not in rule.languages or not rule.regex.search(added_line):
                    continue
                if (
                    rule.requires_yaml_unsafe_loader
                    and re.search(r"\bSafeLoader\b", added_line, re.IGNORECASE)
                ):
                    continue
                severity = rule.severity
                title = rule.title
                if test_file:
                    severity = _TEST_SEVERITY[severity]
                    title += " (test file)"
                findings.append(
                    Finding(
                        id=f"{rule.id}:{changed_file.filename}:{line_number}",
                        category="pattern",
                        severity=severity,
                        title=title,
                        description=title + " detected in an added line.",
                        file=changed_file.filename,
                        line=line_number,
                        snippet=added_line.strip()[:240],
                        suggestion=rule.suggestion,
                        source="rule",
                    )
                )

    return findings
