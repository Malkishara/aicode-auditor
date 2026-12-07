import re
from dataclasses import dataclass

from app.checks.diff_utils import is_comment_line, iter_added_lines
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
_SQL_KEYWORD = re.compile(r"\b(?:SELECT|INSERT|UPDATE|DELETE)\b", re.IGNORECASE)


def _is_own_rule_definition(path: str, line: str) -> bool:
    normalized_path = path.replace("\\", "/").lower()
    return normalized_path.startswith("backend/app/checks/") and bool(
        _RULE_DEFINITION_LINE.search(line)
    )


def _string_literal_end(line: str, start: int, is_python: bool) -> int | None:
    quote = line[start]
    delimiter = quote * 3 if is_python and line.startswith(quote * 3, start) else quote
    index = start + len(delimiter)
    while index < len(line):
        if line[index] == "\\":
            index += 2
        elif line.startswith(delimiter, index):
            return index + len(delimiter)
        else:
            index += 1
    return None


def _mask_strings_and_comments(line: str, extension: str) -> str:
    is_python = extension == ".py"
    masked = list(line)
    index = 0
    while index < len(line):
        if is_python and line[index] == "#":
            masked[index:] = " " * (len(line) - index)
            break
        if not is_python and line.startswith("//", index):
            masked[index:] = " " * (len(line) - index)
            break
        if line[index] in {"'", '"'} or (not is_python and line[index] == "`"):
            end = _string_literal_end(line, index, is_python)
            end = len(line) if end is None else end
            masked[index:end] = " " * (end - index)
            index = end
            continue
        index += 1
    return "".join(masked)


def _first_argument_is_plain_string(
    line: str,
    call_start: int,
    is_python: bool,
) -> bool:
    opening_paren = line.find("(", call_start)
    if opening_paren < 0:
        return False

    index = opening_paren + 1
    while index < len(line) and line[index].isspace():
        index += 1
    if index >= len(line):
        return False

    quote_index = index
    if is_python and line[index].isalpha():
        prefix_start = index
        while quote_index < len(line) and line[quote_index].isalpha():
            quote_index += 1
        if line[prefix_start:quote_index].lower() not in {"r", "u"}:
            return False
    if quote_index >= len(line) or line[quote_index] not in {"'", '"'}:
        return False

    end = _string_literal_end(line, quote_index, is_python)
    if end is None:
        return False
    while end < len(line) and line[end].isspace():
        end += 1
    return end < len(line) and line[end] in {",", ")"}


def _has_sql_interpolation(line: str, masked_line: str, extension: str) -> bool:
    is_python = extension == ".py"
    has_concatenation = "+" in masked_line
    index = 0
    while index < len(line):
        if (is_python and line[index] == "#") or (
            not is_python and line.startswith("//", index)
        ):
            break
        if line[index] not in {"'", '"'} and (
            is_python or line[index] != "`"
        ):
            index += 1
            continue

        end = _string_literal_end(line, index, is_python)
        if end is None:
            end = len(line)
        delimiter_length = (
            3 if is_python and line.startswith(line[index] * 3, index) else 1
        )
        content = line[index + delimiter_length : end - delimiter_length]
        prefix_start = index
        while prefix_start > 0 and line[prefix_start - 1].isalpha():
            prefix_start -= 1
        prefix = line[prefix_start:index].lower()
        if _SQL_KEYWORD.search(content):
            if has_concatenation:
                return True
            if is_python and "f" in prefix and "{" in content:
                return True
        index = end
    return False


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
            if is_comment_line(added_line) or _is_own_rule_definition(
                changed_file.filename, added_line
            ):
                continue
            masked_line = _mask_strings_and_comments(added_line, extension)
            for rule in _RULES:
                if rule.id == "sql_concatenation":
                    match_line = added_line
                    match = rule.regex.search(match_line)
                    if match is not None and not _has_sql_interpolation(
                        added_line,
                        masked_line,
                        extension,
                    ):
                        match = None
                elif rule.id == "cors_allow_all":
                    match_line = added_line
                    match = re.search(
                        r"\ballow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\]",
                        match_line,
                        re.IGNORECASE,
                    )
                    if not re.search(r"\ballow_origins\b", masked_line, re.IGNORECASE):
                        match = None
                else:
                    match_line = masked_line
                    match = rule.regex.search(match_line)
                if extension not in rule.languages or match is None:
                    continue
                if (
                    rule.requires_yaml_unsafe_loader
                    and re.search(r"\bSafeLoader\b", match_line, re.IGNORECASE)
                ):
                    continue
                severity = rule.severity
                title = rule.title
                description = title + " detected in an added line."
                if (
                    rule.id in {"subprocess_shell", "os_system"}
                    and _first_argument_is_plain_string(
                        added_line,
                        match.start(),
                        extension == ".py",
                    )
                ):
                    severity = Severity.LOW
                    description += " The first argument is a constant command."
                if test_file:
                    severity = _TEST_SEVERITY[severity]
                    title += " (test file)"
                findings.append(
                    Finding(
                        id=f"{rule.id}:{changed_file.filename}:{line_number}",
                        category="pattern",
                        severity=severity,
                        title=title,
                        description=description,
                        file=changed_file.filename,
                        line=line_number,
                        snippet=added_line.strip()[:240],
                        suggestion=rule.suggestion,
                        source="rule",
                    )
                )

    return findings
