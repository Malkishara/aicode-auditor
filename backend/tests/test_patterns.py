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


def test_comment_lines_with_risky_code_are_ignored() -> None:
    findings = check_patterns(
        [
            _file("  # eval(user_input)", "app.py"),
            _file("  // eval(user_input)", "app.js"),
            _file("value = None  # eval(user_input)", "app.py"),
            _file("const value = null; // eval(user_input)", "app.js"),
        ]
    )

    assert findings == []


def test_java_hostname_verifier_method_returning_true_is_reported() -> None:
    risky = (
        "HostnameVerifier verifier = new HostnameVerifier() { "
        "public boolean verify(String host, SSLSession session) { return true; } };"
    )
    safe = (
        "HostnameVerifier verifier = new HostnameVerifier() { "
        "public boolean verify(String host, SSLSession session) { "
        "return host.equals(session.getPeerHost()); } };"
    )

    assert check_patterns([_file(risky, "src/Hostname.java")])
    assert check_patterns([_file(safe, "src/Hostname.java")]) == []


def test_java_empty_exception_handler_is_reported() -> None:
    assert check_patterns(
        [_file("try { run(); } catch (Exception e) {}", "src/EmptyCatch.java")]
    )
    assert check_patterns(
        [
            _file(
                "try { run(); } catch (Exception e) { recover(); }",
                "src/EmptyCatch.java",
            )
        ]
    ) == []


@pytest.mark.parametrize(
    ("filename", "line"),
    [
        ("app.py", 'message = "eval(user_input)"'),
        ("app.py", "message = 'eval(user_input)'"),
        ("app.py", 'message = """eval(user_input)"""'),
        ("app.py", "message = '''eval(user_input)'''"),
        ("app.js", 'const message = "eval(user_input)"'),
        ("app.js", "const message = `eval(user_input)`"),
    ],
)
def test_eval_inside_string_literals_is_ignored(filename: str, line: str) -> None:
    assert check_patterns([_file(line, filename)]) == []


def test_real_eval_call_is_still_detected() -> None:
    findings = check_patterns([_file("result = eval(user_input)", "app.py")])

    assert len(findings) == 1
    assert findings[0].title == "Dynamic eval call"


@pytest.mark.parametrize(
    "line",
    [
        'message = "SELECT * FROM users + cached"',
        'message = "safe text"  # SELECT * FROM users + cached',
    ],
)
def test_sql_keywords_inside_strings_or_comments_are_ignored(line: str) -> None:
    assert check_patterns([_file(line, "app.py")]) == []


@pytest.mark.parametrize(
    ("line", "title"),
    [
        ('subprocess.run("echo safe", shell=True)', "Subprocess invoked with shell=True"),
        ('os.system("echo safe")', "os.system call"),
        ('os.system(r"echo safe")', "os.system call"),
    ],
)
def test_constant_shell_commands_are_low_severity(line: str, title: str) -> None:
    findings = check_patterns([_file(line, "app.py")])

    assert len(findings) == 1
    assert findings[0].title == title
    assert findings[0].severity == Severity.LOW
    assert "constant command" in findings[0].description


@pytest.mark.parametrize(
    "line",
    [
        "subprocess.run(command, shell=True)",
        'subprocess.run(f"echo {user_input}", shell=True)',
        'subprocess.run("echo " + user_input, shell=True)',
        "os.system(command)",
        'os.system("echo " + user_input)',
    ],
)
def test_dynamic_shell_commands_remain_high_severity(line: str) -> None:
    findings = check_patterns([_file(line, "app.py")])

    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH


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
        "dangerouslySetInnerHTML = value",
        "src/backend/app/checks/patterns.py",
    )

    assert check_patterns([rule_definition]) == []
    assert check_patterns([matching_code])


@pytest.mark.parametrize(
    ("filename", "risky_line", "safe_line", "expected_severity"),
    [
        (
            "src/Command.java",
            "Runtime.getRuntime().exec(command);",
            'Runtime.getRuntime().exec("whoami");',
            Severity.HIGH,
        ),
        (
            "src/Command.java",
            "new ProcessBuilder(command, options);",
            'new ProcessBuilder("git", "status");',
            Severity.HIGH,
        ),
        (
            "src/Query.java",
            'statement.executeQuery("SELECT * FROM users WHERE id = " + userId);',
            'connection.prepareStatement("SELECT * FROM users WHERE id = ?");',
            Severity.HIGH,
        ),
        (
            "src/Query.java",
            'String sql = "SELECT * FROM users WHERE id = " + userId; connection.createStatement();',
            'String sql = "SELECT * FROM users WHERE id = ?"; connection.createStatement();',
            Severity.HIGH,
        ),
        (
            "src/Digest.java",
            'MessageDigest.getInstance("MD5");',
            'MessageDigest.getInstance("SHA-256");',
            Severity.MEDIUM,
        ),
        (
            "src/Deserialize.java",
            "new ObjectInputStream(input);",
            "new ObjectOutputStream(output);",
            Severity.HIGH,
        ),
        (
            "src/Tls.java",
            "TrustManager manager = new X509TrustManager() { public void checkServerTrusted(X509Certificate[] chain, String authType) {} };",
            "TrustManager manager = new X509TrustManager() { public void checkServerTrusted(X509Certificate[] chain, String authType) { validate(chain); } };",
            Severity.HIGH,
        ),
        (
            "src/Hostname.java",
            "HostnameVerifier verifier = (host, session) -> true;",
            "HostnameVerifier verifier = (host, session) -> host.equals(session.getPeerHost());",
            Severity.HIGH,
        ),
        (
            "src/Cors.java",
            '@CrossOrigin(origins = "*")',
            '@CrossOrigin(origins = "https://example.com")',
            Severity.MEDIUM,
        ),
        (
            "src/Cors.java",
            'config.allowedOrigins("*");',
            'config.allowedOrigins("https://example.com");',
            Severity.MEDIUM,
        ),
        (
            "src/Exceptions.java",
            "try { run(); } catch (Exception e) { e.printStackTrace(); }",
            'try { run(); } catch (Exception e) { logger.error("Request failed", e); }',
            Severity.LOW,
        ),
    ],
)
def test_java_patterns_have_positive_and_negative_cases(
    filename: str,
    risky_line: str,
    safe_line: str,
    expected_severity: Severity,
) -> None:
    findings = check_patterns([_file(risky_line, filename)])

    assert len(findings) == 1
    assert findings[0].severity == expected_severity
    assert check_patterns([_file(safe_line, filename)]) == []


@pytest.mark.parametrize(
    ("filename", "line", "should_report"),
    [
        ("src/main/resources/application.properties", "spring.datasource.password=hunter2", True),
        ("src/main/resources/application.yml", "spring.datasource.password: hunter2", True),
        ("src/main/resources/application.yml", "api-key: ${SERVICE_API_KEY}", False),
        ("src/main/resources/application.properties", "password=${DB_PASSWORD}", False),
    ],
)
def test_application_configuration_secrets(
    filename: str,
    line: str,
    should_report: bool,
) -> None:
    findings = check_patterns([_file(line, filename)])

    assert bool(findings) is should_report
    if findings:
        assert findings[0].severity == Severity.HIGH
        assert "hunter2" not in (findings[0].snippet or "")


def test_java_rules_ignore_block_comments_and_string_literals() -> None:
    findings = check_patterns(
        [
            _file("/* Runtime.getRuntime().exec(command); */", "src/Comment.java"),
            _file('String note = "new ObjectInputStream(input)";', "src/String.java"),
        ]
    )

    assert findings == []
