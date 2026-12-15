import re
from bisect import bisect_right
from dataclasses import dataclass

from app.checks.coverage import is_binary_file, is_lockfile
from app.checks.diff_utils import is_comment_line, iter_added_lines
from app.checks.path_utils import is_test_path, matches_ignore_paths
from app.models import ChangedFile, Finding, Severity


_SUPPORTED_LANGUAGES = frozenset({".py", ".js", ".ts", ".jsx", ".tsx"})
_JAVA_LANGUAGE = frozenset({".java"})
_CONFIG_LANGUAGES = frozenset({".properties", ".yml", ".yaml"})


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
    languages: frozenset[str] | None = None,
) -> PatternRule:
    return PatternRule(
        id=rule_id,
        regex=re.compile(expression, flags),
        languages=_SUPPORTED_LANGUAGES if languages is None else languages,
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

_JAVA_RULES = (
    _rule(
        "java_process_execution",
        r"\bRuntime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(|\bnew\s+ProcessBuilder\s*\(",
        Severity.HIGH,
        "Process execution uses a non-literal argument",
        "Validate commands and pass fixed executable arguments rather than user-controlled input.",
        languages=_JAVA_LANGUAGE,
    ),
    _rule(
        "java_sql_concatenation",
        r"\b(?:executeQuery|executeUpdate|createStatement)\s*\(",
        Severity.HIGH,
        "SQL query built with string concatenation",
        "Use a PreparedStatement with bound parameters instead of concatenating SQL.",
        languages=_JAVA_LANGUAGE,
    ),
    _rule(
        "java_weak_digest",
        r"\bMessageDigest\s*\.\s*getInstance\s*\(",
        Severity.MEDIUM,
        "Weak message digest algorithm",
        "Use a modern digest such as SHA-256.",
        languages=_JAVA_LANGUAGE,
    ),
    _rule(
        "java_object_input_stream",
        r"\bnew\s+ObjectInputStream\s*\(",
        Severity.HIGH,
        "Unsafe Java deserialization",
        "Avoid deserializing untrusted data with ObjectInputStream.",
        languages=_JAVA_LANGUAGE,
    ),
    _rule(
        "java_trust_all_certificates",
        r"\b(?:TrustManager|X509TrustManager)\b",
        Severity.HIGH,
        "TLS TrustManager accepts all certificates",
        "Validate certificate chains instead of accepting every certificate.",
        languages=_JAVA_LANGUAGE,
    ),
    _rule(
        "java_hostname_verifier",
        r"\bHostnameVerifier\b",
        Severity.HIGH,
        "HostnameVerifier accepts every hostname",
        "Verify the requested hostname against the certificate.",
        languages=_JAVA_LANGUAGE,
    ),
    _rule(
        "java_cors_allow_all",
        r"(?:@CrossOrigin\b|\ballowedOrigins\s*\()",
        Severity.MEDIUM,
        "CORS allows all origins",
        "Restrict allowed origins to trusted sites.",
        languages=_JAVA_LANGUAGE,
    ),
    _rule(
        "java_empty_exception_handler",
        r"\bcatch\s*\(",
        Severity.LOW,
        "Exception handler is empty or only prints the stack trace",
        "Handle the exception or log it through the application's logger.",
        languages=_JAVA_LANGUAGE,
    ),
)

_CONFIG_RULES = (
    _rule(
        "config_hardcoded_secret",
        r"(?:^|[.\w-])(?:password|secret|api[-_]?key)\s*[:=]\s*(?P<value>.*?)\s*$",
        Severity.HIGH,
        "Hardcoded secret in application configuration",
        "Load the value from an environment variable or secret store.",
        flags=re.IGNORECASE,
        languages=_CONFIG_LANGUAGES,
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


def _mask_strings_and_comments(
    line: str,
    extension: str,
    in_block_comment: bool = False,
) -> tuple[str, bool]:
    is_python = extension == ".py"
    masked = list(line)
    index = 0
    while index < len(line):
        if in_block_comment:
            comment_end = line.find("*/", index)
            end = len(line) if comment_end < 0 else comment_end + 2
            masked[index:end] = " " * (end - index)
            index = end
            in_block_comment = comment_end < 0
            continue
        if is_python and line[index] == "#":
            masked[index:] = " " * (len(line) - index)
            break
        if not is_python and line.startswith("//", index):
            masked[index:] = " " * (len(line) - index)
            break
        if not is_python and line.startswith("/*", index):
            comment_end = line.find("*/", index + 2)
            end = len(line) if comment_end < 0 else comment_end + 2
            masked[index:end] = " " * (end - index)
            index = end
            in_block_comment = comment_end < 0
            continue
        if line[index] in {"'", '"'} or (not is_python and line[index] == "`"):
            end = _string_literal_end(line, index, is_python)
            end = len(line) if end is None else end
            masked[index:end] = " " * (end - index)
            index = end
            continue
        index += 1
    return "".join(masked), in_block_comment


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
    in_block_comment = False
    while index < len(line):
        if in_block_comment:
            comment_end = line.find("*/", index)
            if comment_end < 0:
                break
            index = comment_end + 2
            in_block_comment = False
            continue
        if (is_python and line[index] == "#") or (
            not is_python and line.startswith("//", index)
        ):
            break
        if not is_python and line.startswith("/*", index):
            comment_end = line.find("*/", index + 2)
            if comment_end < 0:
                break
            index = comment_end + 2
            continue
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


def _added_code_blocks(
    added_lines: list[tuple[int, str]],
) -> list[list[tuple[int, str]]]:
    blocks: list[list[tuple[int, str]]] = []
    for line in added_lines:
        if not blocks or line[0] != blocks[-1][-1][0] + 1:
            blocks.append([])
        blocks[-1].append(line)
    return blocks


def _mask_code_block(
    lines: list[tuple[int, str]],
    extension: str,
) -> str:
    masked_lines: list[str] = []
    in_block_comment = False
    for _, line in lines:
        masked_line, in_block_comment = _mask_strings_and_comments(
            line,
            extension,
            in_block_comment,
        )
        masked_lines.append(masked_line)
    return "\n".join(masked_lines)


def _java_arguments_are_literals(line: str, opening_paren: int) -> bool:
    if opening_paren < 0 or line[opening_paren] != "(":
        return False

    arguments: list[str] = []
    argument_start = opening_paren + 1
    depth = 0
    quote: str | None = None
    escaped = False
    for index in range(argument_start, len(line)):
        character = line[index]
        if quote is not None:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == quote:
                quote = None
            continue
        if character in {"'", '"'}:
            quote = character
        elif character in "([{":
            depth += 1
        elif character == ")":
            if depth == 0:
                arguments.append(line[argument_start:index].strip())
                break
            depth -= 1
        elif character in "]}":
            depth -= 1
        elif character == "," and depth == 0:
            arguments.append(line[argument_start:index].strip())
            argument_start = index + 1
    else:
        return False

    literal = re.compile(r'"(?:\\.|[^"\\])*"\Z')
    return bool(arguments) and all(literal.fullmatch(argument) for argument in arguments)


def _java_rule_matches(
    raw: str,
    masked: str,
) -> list[tuple[PatternRule, int]]:
    matches: list[tuple[PatternRule, int]] = []
    for rule in _JAVA_RULES:
        if rule.id == "java_process_execution":
            for match in rule.regex.finditer(masked):
                if not _java_arguments_are_literals(raw, match.end() - 1):
                    matches.append((rule, match.start()))
        elif rule.id == "java_sql_concatenation":
            if _has_sql_interpolation(raw, masked, ".java"):
                matches.extend(
                    (rule, match.start()) for match in rule.regex.finditer(masked)
                )
        elif rule.id == "java_weak_digest":
            weak_digest = re.search(
                r'\bMessageDigest\s*\.\s*getInstance\s*\(\s*["\'](?:MD5|SHA-1)["\']\s*\)',
                raw,
                re.IGNORECASE,
            )
            if weak_digest and rule.regex.search(
                masked[weak_digest.start() : weak_digest.end()]
            ):
                matches.append((rule, weak_digest.start()))
        elif rule.id == "java_trust_all_certificates":
            unsafe_trust_manager = re.search(
                r"\b(?:TrustManager|X509TrustManager)\b[\s\S]{0,2000}?"
                r"\bcheckServerTrusted\s*\([^)]*\)\s*\{\s*\}",
                masked,
            )
            if unsafe_trust_manager:
                target = re.search(
                    r"\bcheckServerTrusted\s*\(",
                    masked[unsafe_trust_manager.start() : unsafe_trust_manager.end()],
                )
                if target:
                    matches.append(
                        (rule, unsafe_trust_manager.start() + target.start())
                    )
        elif rule.id == "java_hostname_verifier":
            unsafe_verifier = re.search(
                r"\bHostnameVerifier\b[\s\S]{0,2000}?"
                r"(?:\bverify\s*\([^)]*\)\s*\{\s*return\s+true\s*;?\s*\}"
                r"|\([^)]*\)\s*->\s*true\b)",
                masked,
            )
            if unsafe_verifier:
                target = re.search(
                    r"\bverify\s*\(|->",
                    masked[unsafe_verifier.start() : unsafe_verifier.end()],
                )
                if target:
                    matches.append((rule, unsafe_verifier.start() + target.start()))
        elif rule.id == "java_cors_allow_all":
            wildcard_origins = re.search(
                r'@CrossOrigin\s*\([^)]*\borigins\s*=\s*["\']\*["\']'
                r"|\ballowedOrigins\s*\(\s*[\"']\*[\"']",
                raw,
                re.DOTALL,
            )
            if wildcard_origins and rule.regex.search(
                masked[wildcard_origins.start() : wildcard_origins.end()]
            ):
                matches.append((rule, wildcard_origins.start()))
        elif rule.id == "java_empty_exception_handler":
            for match in re.finditer(
                r"\bcatch\s*\(\s*(?:[\w.$]*\.)?Exception\s+"
                r"(?P<variable>[A-Za-z_$]\w*)\s*\)\s*\{\s*"
                r"(?:(?P=variable)\s*\.\s*printStackTrace\s*\(\s*\)\s*;\s*)?\}",
                masked,
            ):
                matches.append((rule, match.start()))
        elif rule.id == "java_object_input_stream":
            matches.extend(
                (rule, match.start()) for match in rule.regex.finditer(masked)
            )
    return matches


def _java_findings(
    filename: str,
    patch: str,
    *,
    test_file: bool,
) -> list[Finding]:
    findings: list[Finding] = []
    added_lines = list(iter_added_lines(patch))
    for block in _added_code_blocks(added_lines):
        raw = "\n".join(line for _, line in block)
        masked = _mask_code_block(block, ".java")
        offsets = [0]
        for line in raw.split("\n")[:-1]:
            offsets.append(offsets[-1] + len(line) + 1)

        seen: set[tuple[str, int]] = set()
        for rule, offset in _java_rule_matches(raw, masked):
            line_index = bisect_right(offsets, offset) - 1
            line_number, added_line = block[line_index]
            key = (rule.id, line_number)
            if key in seen:
                continue
            seen.add(key)

            severity = rule.severity
            title = rule.title
            if test_file:
                severity = _TEST_SEVERITY[severity]
                title += " (test file)"
            findings.append(
                Finding(
                    id=f"{rule.id}:{filename}:{line_number}",
                    category="pattern",
                    severity=severity,
                    title=title,
                    description=title + " detected in an added line.",
                    file=filename,
                    line=line_number,
                    snippet=added_line.strip()[:240],
                    suggestion=rule.suggestion,
                    source="rule",
                )
            )
    return findings


def _configuration_findings(
    filename: str,
    patch: str,
    *,
    test_file: bool,
) -> list[Finding]:
    findings: list[Finding] = []
    basename = filename.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if not re.fullmatch(r"application(?:-[^.]+)?\.(?:properties|ya?ml)", basename):
        return findings

    for line_number, added_line in iter_added_lines(patch):
        if is_comment_line(added_line) or added_line.lstrip().startswith("!"):
            continue
        for rule in _CONFIG_RULES:
            match = rule.regex.search(added_line)
            if match is None:
                continue
            value = match.group("value").strip().split("#", 1)[0].strip()
            if value.startswith(("'", '"')) and value.endswith(value[0]):
                value = value[1:-1]
            if not value or re.fullmatch(r"\$\{[^}]+\}", value):
                continue
            if added_line[match.start("value") :].lstrip().startswith(
                ("'", '"')
            ) and len(value) >= 8:
                continue

            severity = rule.severity
            title = rule.title
            if test_file:
                severity = _TEST_SEVERITY[severity]
                title += " (test file)"
            start, end = match.span("value")
            snippet = added_line[:start] + "****" + added_line[end:]
            findings.append(
                Finding(
                    id=f"{rule.id}:{filename}:{line_number}",
                    category="secret",
                    severity=severity,
                    title=title,
                    description=title + " detected in an added line.",
                    file=filename,
                    line=line_number,
                    snippet=snippet.strip()[:240],
                    suggestion=rule.suggestion,
                    source="rule",
                )
            )
    return findings


def check_patterns(
    files: list[ChangedFile],
    ignore_paths: list[str] | None = None,
) -> list[Finding]:
    findings: list[Finding] = []

    for changed_file in files:
        extension = "." + changed_file.filename.rsplit(".", 1)[-1].lower() if "." in changed_file.filename else ""
        if (
            matches_ignore_paths(changed_file.filename, ignore_paths)
            or is_lockfile(changed_file.filename)
            or is_binary_file(changed_file.filename)
            or not changed_file.patch
        ):
            continue

        test_file = is_test_path(changed_file.filename)
        if extension in _JAVA_LANGUAGE:
            findings.extend(
                _java_findings(
                    changed_file.filename,
                    changed_file.patch,
                    test_file=test_file,
                )
            )
            continue
        if extension in _CONFIG_LANGUAGES:
            findings.extend(
                _configuration_findings(
                    changed_file.filename,
                    changed_file.patch,
                    test_file=test_file,
                )
            )
            continue
        if extension not in _SUPPORTED_LANGUAGES:
            continue

        in_block_comment = False
        for line_number, added_line in iter_added_lines(changed_file.patch):
            if is_comment_line(added_line) or _is_own_rule_definition(
                changed_file.filename, added_line
            ):
                continue
            masked_line, in_block_comment = _mask_strings_and_comments(
                added_line,
                extension,
                in_block_comment,
            )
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
