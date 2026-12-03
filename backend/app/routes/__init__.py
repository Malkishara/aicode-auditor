from fastapi import APIRouter

from app.routes.audit import router as audit_router

router = APIRouter()
router.include_router(audit_router)
