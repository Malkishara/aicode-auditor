from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

import app.routes.audit as audit_route
from app.github.fetch_pr import GitHubError, GitHubRateLimitError, PrNotFoundError
from app.main import app
from app.models import LLMMetadata, Report, ReportStats


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    audit_route._audit_requests.clear()
    return TestClient(app)


def _report() -> Report:
    return Report(
        id="report-123",
        pr_url="https://github.com/acme/widget/pull/42",
        pr_title="Add feature",
        pr_author="contributor",
        created_at=datetime.now(timezone.utc),
        risk_score=0,
        risk_level="low",
        summary="No issues found.",
        stats=ReportStats(files_analyzed=1, truncated=False),
        llm=LLMMetadata(
            enabled=True,
            provider="ollama",
            model="llama3.2:1b",
            input_tokens=0,
            output_tokens=0,
            duration_seconds=0,
        ),
    )


def test_post_audit_returns_report(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def run_audit(pr_url: str, use_llm: bool = True) -> Report:
        assert pr_url == "https://github.com/acme/widget/pull/42"
        assert use_llm is False
        return _report()

    monkeypatch.setattr(audit_route, "run_audit", run_audit)

    response = client.post(
        "/api/audit",
        json={"pr_url": "https://github.com/acme/widget/pull/42", "use_llm": False},
    )

    assert response.status_code == 200
    assert response.json()["id"] == "report-123"


def test_bad_pr_url_returns_400(client: TestClient) -> None:
    response = client.post("/api/audit", json={"pr_url": "not a URL"})

    assert response.status_code == 400
    assert "error" in response.json()


@pytest.mark.parametrize(
    ("error", "status"),
    [
        (PrNotFoundError("missing"), 404),
        (GitHubRateLimitError("limited"), 429),
        (GitHubError("upstream failed"), 502),
    ],
)
def test_github_errors_map_to_http_status(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    error: Exception,
    status: int,
) -> None:
    async def fail_audit(*args: object) -> Report:
        raise error

    monkeypatch.setattr(audit_route, "run_audit", fail_audit)

    response = client.post(
        "/api/audit",
        json={"pr_url": "https://github.com/acme/widget/pull/42"},
    )

    assert response.status_code == status
    assert response.json() == {"error": str(error)}


def test_rate_limit_returns_429_after_ten_audits(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def run_audit(*args: object) -> Report:
        return _report()

    monkeypatch.setattr(audit_route, "run_audit", run_audit)
    payload = {"pr_url": "https://github.com/acme/widget/pull/42"}

    for _ in range(10):
        assert client.post("/api/audit", json=payload).status_code == 200

    response = client.post("/api/audit", json=payload)

    assert response.status_code == 429
    assert response.json() == {"error": "Audit rate limit exceeded. Try again later."}


def test_get_report_by_id(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(audit_route, "get_report", lambda report_id: _report())

    response = client.get("/api/report/report-123")

    assert response.status_code == 200
    assert response.json()["id"] == "report-123"


def test_get_missing_report_returns_404(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(audit_route, "get_report", lambda report_id: None)

    response = client.get("/api/report/missing")

    assert response.status_code == 404
    assert response.json() == {"error": "Report not found."}
