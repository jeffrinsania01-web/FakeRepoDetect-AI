from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from uuid import UUID

from app.db.session import get_session
from app.models import Report, Analysis
from app.schemas import ReportResponse, ReportCreate

router = APIRouter()


@router.get("/{analysis_id}", response_model=ReportResponse)
async def get_report(
    analysis_id: UUID,
    db: AsyncSession = Depends(get_session),
):
    result = await db.execute(
        select(Report).where(Report.analysis_id == analysis_id)
    )
    report = result.scalar_one_or_none()
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")
    return report


@router.post("", response_model=ReportResponse, status_code=201)
async def create_report(
    report: ReportCreate,
    db: AsyncSession = Depends(get_session),
):
    result = await db.execute(
        select(Analysis).where(Analysis.id == report.analysis_id)
    )
    analysis = result.scalar_one_or_none()
    if not analysis:
        raise HTTPException(status_code=404, detail="Analysis not found")

    existing = await db.execute(
        select(Report).where(Report.analysis_id == report.analysis_id)
    )
    if existing.scalar_one_or_none():
        raise HTTPException(status_code=409, detail="Report already exists for this analysis")

    db_report = Report(**report.model_dump())
    db.add(db_report)
    await db.commit()
    await db.refresh(db_report)
    return db_report