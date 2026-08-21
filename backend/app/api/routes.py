from fastapi import APIRouter

from app.api.routes_analysis import router as analysis_router

router = APIRouter()
router.include_router(analysis_router, prefix="/analysis", tags=["analysis"])
