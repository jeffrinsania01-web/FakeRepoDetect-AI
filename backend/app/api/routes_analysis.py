from fastapi import APIRouter, HTTPException

from app.schemas.analysis import AnalysisRequest, AnalysisResponse

router = APIRouter()


@router.post("/scan", response_model=AnalysisResponse)
async def scan_repository(request: AnalysisRequest):
    raise HTTPException(status_code=501, detail="Not yet implemented")


@router.get("/scan/{task_id}", response_model=AnalysisResponse)
async def get_scan_result(task_id: str):
    raise HTTPException(status_code=501, detail="Not yet implemented")
