import time
from collections import defaultdict, deque

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from app.github.fetch_pr import (
    GitHubError,
    GitHubRateLimitError,
    PrNotFoundError,
)
from app.models import AuditRequest, Report
from app.services.audit_service import get_report, run_audit

router = APIRouter()
_RATE_LIMIT = 10
_RATE_WINDOW_SECONDS = 60 * 60
_audit_requests: dict[str, deque[float]] = defaultdict(deque)


@router.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@router.post("/audit", response_model=Report)
async def audit(body: AuditRequest, request: Request) -> Report | JSONResponse:
    client_ip = request.client.host if request.client else "unknown"
    now = time.monotonic()
    requests = _audit_requests[client_ip]
    while requests and now - requests[0] >= _RATE_WINDOW_SECONDS:
        requests.popleft()
    if len(requests) >= _RATE_LIMIT:
        return JSONResponse(
            status_code=429,
            content={"error": "Audit rate limit exceeded. Try again later."},
        )
    requests.append(now)

    try:
        return await run_audit(body.pr_url, body.use_llm)
    except ValueError as exc:
        return JSONResponse(status_code=400, content={"error": str(exc)})
    except PrNotFoundError as exc:
        return JSONResponse(status_code=404, content={"error": str(exc)})
    except GitHubRateLimitError as exc:
        return JSONResponse(status_code=429, content={"error": str(exc)})
    except GitHubError as exc:
        return JSONResponse(status_code=502, content={"error": str(exc)})


@router.get("/report/{report_id}", response_model=Report)
def report_by_id(report_id: str) -> Report | JSONResponse:
    report = get_report(report_id)
    if report is None:
        return JSONResponse(status_code=404, content={"error": "Report not found."})
    return report
