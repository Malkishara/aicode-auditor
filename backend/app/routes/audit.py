from fastapi import APIRouter

router = APIRouter()


@router.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@router.post("/audit")
def audit() -> None:
    # TODO: Accept AuditRequest and return an audit report.
    raise NotImplementedError
