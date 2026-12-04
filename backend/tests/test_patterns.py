import pytest

from app.checks.patterns import check_patterns
from app.models import ChangedFile, Severity


def _file(line: str, filename: str) -> ChangedFile:
    return ChangedFile(
        filename=filename,
        status="modified",
        additions=1,
        deletions=0,
        patch=f"@@ -1,0 +1 @@\n+{line}\n",
    )


@pytest.mark.parametrize(
    ("filename", "line", "safe_line"),
    [
        ("app.py", "result = eval(value)", "result = literal(value)"),
        ("app.py", "exec(user_input)", "execute_safely(user_input)"),
        ("app.js", "const run = new Function(source)", "const run = makeFunction(source)"),
        (
            "app.py",
            'query = f"SELECT * FROM users WHERE id={user_id}"',
            'query = "SELECT * FROM users WHERE id=%s"',
        ),
        (
            "app.py",
            "subprocess.run(command, shell=True)",
            "subprocess.run([command], shell=False)",
        ),
        ("app.py", "os.system(command)", "os.path.join(root, name)"),
        (
            "app.py",
            'app = FastAPI(allow_origins=["*"])',
            'app = FastAPI(allow_origins=["https://example.com"])',
        ),
        (
            "app.py",
            "requests.get(url, verify=False)",
            "requests.get(url, verify=True)",
        ),
        (
            "app.py",
            "app.run(debug=True)",
            "app.run(debug=False)",
        ),
        ("app.py", "except:", "except ValueError:"),
        (
            "app.py",
            "except Exception: pass",
            "except Exception: log_error()",
        ),
        ("app.py", "pickle.loads(payload)", "json.loads(payload)"),
        ("app.py", "yaml.load(payload)", "yaml.load(payload, Loader=yaml.SafeLoader)"),
        ("app.js", "element.innerHTML = value", "element.textContent = value"),
        (
            "app.jsx",
            "return <div dangerouslySetInnerHTML={{__html: value}} />",
            "return <div>{value}</div>",
        ),
    ],
)
def test_patterns_have_positive_and_negative_cases(
    filename: str, line: str, safe_line: str
) -> None:
    assert check_patterns([_file(line, filename)])
    assert check_patterns([_file(safe_line, filename)]) == []


def test_patterns_ignore_removed_lines_and_unsupported_extensions() -> None:
    removed = ChangedFile(
        filename="app.py",
        status="modified",
        additions=0,
        deletions=1,
        patch="@@ -1 +0,0 @@\n-eval(value)\n",
    )
    unsupported = _file("eval(value)", "notes.txt")

    assert check_patterns([removed, unsupported]) == []


def test_test_file_findings_are_downgraded_and_labeled() -> None:
    findings = check_patterns(
        [_file("eval(user_input)", "src/__tests__/sample.test.ts")]
    )

    assert len(findings) == 1
    assert findings[0].severity == Severity.MEDIUM
    assert findings[0].title.endswith(" (test file)")


@pytest.mark.parametrize(
    ("line", "expected_severity"),
    [
        ('app = FastAPI(allow_origins=["*"])', Severity.LOW),
        ("except:", Severity.INFO),
    ],
)
def test_test_file_patterns_downgrade_each_severity_level(
    line: str, expected_severity: Severity
) -> None:
    findings = check_patterns([_file(line, "tests/test_server.py")])

    assert len(findings) == 1
    assert findings[0].severity == expected_severity
    assert findings[0].title.endswith(" (test file)")


def test_ignore_paths_skips_pattern_findings() -> None:
    findings = check_patterns(
        [_file("eval(user_input)", "src/generated/output.js")],
        ignore_paths=["**/generated/**"],
    )

    assert findings == []


def test_own_rule_definitions_are_skipped_only_in_check_module_paths() -> None:
    rule_definition = _file(
        '_rule("dangerouslySetInnerHTML", r"\\bx\\b")',
        "backend/app/checks/patterns.py",
    )
    matching_code = _file(
        '_rule("dangerouslySetInnerHTML", r"\\bx\\b")',
        "src/backend/app/checks/patterns.py",
    )

    assert check_patterns([rule_definition]) == []
    assert check_patterns([matching_code])
