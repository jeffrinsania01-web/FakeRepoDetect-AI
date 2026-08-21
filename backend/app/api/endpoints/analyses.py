from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from sqlalchemy.orm import selectinload
from uuid import UUID
from typing import List, Optional

from app.db.session import get_session
from app.models import Analysis, AnalysisStatus, RiskLevel, Finding
from app.schemas import AnalysisResponse, AnalysisListResponse, AnalysisUpdate

router = APIRouter()


@router.get("", response_model=AnalysisListResponse)
async def list_analyses(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    repository_id: Optional[UUID] = None,
    status: Optional[AnalysisStatus] = None,
    risk_level: Optional[RiskLevel] = None,
    db: AsyncSession = Depends(get_session),
):
    query = select(Analysis).options(selectinload(Analysis.findings))

    if repository_id:
        query = query.where(Analysis.repository_id == repository_id)
    if status:
        query = query.where(Analysis.status == status)
    if risk_level:
        query = query.where(Analysis.risk_level == risk_level)

    total_query = select(func.count()).select_from(query.subquery())
    total = await db.scalar(total_query) or 0

    query = query.order_by(Analysis.started_at.desc().nullslast())
    query = query.offset((page - 1) * page_size).limit(page_size)

    result = await db.execute(query)
    analyses = result.scalars().all()

    return AnalysisListResponse(
        items=analyses,
        total=total,
        page=page,
        page_size=page_size,
        total_pages=(total + page_size - 1) // page_size,
    )


@router.get("/{analysis_id}", response_model=AnalysisResponse)
async def get_analysis(
    analysis_id: UUID,
    db: AsyncSession = Depends(get_session),
):
    result = await db.execute(
        select(Analysis)
        .options(selectinload(Analysis.findings))
        .where(Analysis.id == analysis_id)
    )
    analysis = result.scalar_one_or_none()
    if not analysis:
        raise HTTPException(status_code=404, detail="Analysis not found")
    return analysis


@router.patch("/{analysis_id}", response_model=AnalysisResponse)
async def update_analysis(
    analysis_id: UUID,
    update_data: AnalysisUpdate,
    db: AsyncSession = Depends(get_session),
):
    result = await db.execute(
        select(Analysis).where(Analysis.id == analysis_id)
    )
    analysis = result.scalar_one_or_none()
    if not analysis:
        raise HTTPException(status_code=404, detail="Analysis not found")

    for field, value in update_data.model_dump(exclude_unset=True).items():
        setattr(analysis, field, value)

    await db.commit()
    await db.refresh(analysis)
    return analysis


@router.delete("/{analysis_id}", status_code=204)
async def delete_analysis(
    analysis_id: UUID,
    db: AsyncSession = Depends(get_session),
):
    result = await db.execute(
        select(Analysis).where(Analysis.id == analysis_id)
    )
    analysis = result.scalar_one_or_none()
    if not analysis:
        raise HTTPException(status_code=404, detail="Analysis not found")

    await db.delete(analysis)
    await db.commit()


@router.get("/{analysis_id}/findings")
async def get_analysis_findings(
    analysis_id: UUID,
    category: Optional[str] = None,
    severity: Optional[str] = None,
    db: AsyncSession = Depends(get_session),
):
    result = await db.execute(
        select(Analysis).where(Analysis.id == analysis_id)
    )
    analysis = result.scalar_one_or_none()
    if not analysis:
        raise HTTPException(status_code=404, detail="Analysis not found")

    query = select(Finding).where(Finding.analysis_id == analysis_id)

    if category:
        query = query.where(Finding.category == category)
    if severity:
        query = query.where(Finding.severity == severity)

    query = query.order_by(Finding.severity.desc(), Finding.confidence.desc().nullslast())
    result = await db.execute(query)
    findings = result.scalars().all()

    return {"items": findings, "total": len(findings)}