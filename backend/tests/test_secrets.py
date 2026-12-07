from app.checks.secrets import check_secrets
from app.models import ChangedFile, Severity


def _file(patch: str, filename: str = "src/settings.py") -> ChangedFile:
    return ChangedFile(
        filename=filename,
        status="modified",
        additions=1,
        deletions=0,
        patch=patch,
    )


def test_comment_lines_with_secret_values_are_ignored() -> None:
    patch = (
        "@@ -1,0 +1,2 @@\n"
        '+# GITHUB_TOKEN = "ghp_abcdefghijklmnopqrstuvwxyz1234567890"\n'
        '+  // AWS_ACCESS_KEY_ID = "AKIA1234567890ABCDEF"\n'
    )

    assert check_secrets([_file(patch)]) == []


def test_real_credential_patterns_are_detected_and_masked() -> None:
    aws_key = "AKIA1234567890ABCDEF"
    github_token = "ghp_abcdefghijklmnopqrstuvwxyz1234567890"
    patch = (
        "@@ -1,0 +1,2 @@\n"
        f'+AWS_ACCESS_KEY_ID = "{aws_key}"\n'
        f'+GITHUB_TOKEN = "{github_token}"\n'
    )

    findings = check_secrets([_file(patch)])

    assert len(findings) == 2
    assert all(finding.severity == Severity.CRITICAL for finding in findings)
    assert all(finding.category == "secret" for finding in findings)
    assert all(finding.source == "rule" for finding in findings)
    for finding, secret in zip(findings, (aws_key, github_token)):
        assert secret not in (finding.snippet or "")
        assert "****" in (finding.snippet or "")
        assert secret not in str(finding.model_dump())


def test_generic_secret_assignment_is_high_severity_and_masked() -> None:
    secret = "very-long-password-value"
    findings = check_secrets(
        [_file(f'@@ -1,0 +1 @@\n+password = "{secret}"\n')]
    )

    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH
    assert secret not in str(findings[0].model_dump())


def test_all_secrets_on_one_line_are_masked_in_every_finding() -> None:
    first = "first-password-secret"
    second = "second-token-secret"
    findings = check_secrets(
        [
            _file(
                "@@ -1,0 +1 @@\n"
                f'+password = "{first}"; token = "{second}"\n'
            )
        ]
    )

    assert len(findings) == 2
    for finding in findings:
        assert first not in str(finding.model_dump())
        assert second not in str(finding.model_dump())
        assert "****" in (finding.snippet or "")


def test_test_file_findings_are_downgraded_and_labeled() -> None:
    aws_key = "AKIA1234567890ABCDEF"
    findings = check_secrets(
        [
            _file(
                f'@@ -1,0 +1 @@\n+AWS_ACCESS_KEY_ID = "{aws_key}"\n',
                filename="tests/test_secrets.py",
            )
        ]
    )

    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH
    assert findings[0].title.endswith(" (test file)")


def test_generic_test_secret_downgrades_from_high_to_medium() -> None:
    findings = check_secrets(
        [
            _file(
                '@@ -1,0 +1 @@\n+password = "very-long-password-value"\n',
                filename="tests/test_settings.py",
            )
        ]
    )

    assert findings[0].severity == Severity.MEDIUM
    assert findings[0].title.endswith(" (test file)")


def test_ignore_paths_skips_secret_findings() -> None:
    findings = check_secrets(
        [_file('@@ -1,0 +1 @@\n+password = "very-long-password-value"\n')],
        ignore_paths=["**/settings.py"],
    )

    assert findings == []


def test_obvious_placeholders_and_environment_references_are_ignored() -> None:
    patch = (
        "@@ -1,0 +1,6 @@\n"
        '+password = "your_key_here"\n'
        '+secret = "changeme-now"\n'
        '+api_key = "${API_KEY}"\n'
        '+token = "<insert-token-here>"\n'
        '+password = os.environ["PASSWORD"]\n'
        '+token = process.env.API_TOKEN\n'
    )

    assert check_secrets([_file(patch)]) == []


def test_removed_secret_lines_are_ignored() -> None:
    secret = "removed-secret-value"
    patch = f"@@ -4 +3,0 @@\n-password = '{secret}'\n"

    assert check_secrets([_file(patch)]) == []


def test_other_secret_styles_are_detected() -> None:
    patch = (
        "@@ -1,0 +1,4 @@\n"
        '+key = "sk-ant-abcdefghijklmnopqrstuvwxyz0123456789"\n'
        '+key = "sk-abcdefghijklmnopqrstuvwxyz0123456789"\n'
        '+SLACK = "xoxb-123456789012-123456789012-abcdefghijk"\n'
        "+-----BEGIN RSA PRIVATE KEY-----\n"
    )

    findings = check_secrets([_file(patch)])

    assert len(findings) == 4
    assert all(finding.severity == Severity.CRITICAL for finding in findings)
