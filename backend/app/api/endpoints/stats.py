from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, case
from sqlalchemy.orm import selectinload
from typing import List, Dict, Any
from datetime import datetime, timedelta

from app.db.session import get_session
from app.models import Repository, Analysis, Finding, FindingCategory, FindingSeverity, RiskLevel, AnalysisStatus
from app.schemas import StatsResponse, AnalysisResponse

router = APIRouter()


@router.get("", response_model=StatsResponse)
async def get_statistics(
    db: AsyncSession = Depends(get_session),
):
    total_repos = await db.scalar(select(func.count(Repository.id))) or 0
    total_analyses = await db.scalar(select(func.count(Analysis.id))) or 0

    status_result = await db.execute(
        select(Analysis.status, func.count(Analysis.id)).group_by(Analysis.status)
    )
    analyses_by_status = {status.value: count for status, count in status_result.all()}

    risk_result = await db.execute(
        select(Analysis.risk_level, func.count(Analysis.id)).group_by(Analysis.risk_level)
    )
    analyses_by_risk_level = {level.value: count for level, count in risk_result.all()}

    category_result = await db.execute(
        select(Finding.category, func.count(Finding.id)).group_by(Finding.category)
    )
    findings_by_category = {cat.value: count for cat, count in category_result.all()}

    severity_result = await db.execute(
        select(Finding.severity, func.count(Finding.id)).group_by(Finding.severity)
    )
    findings_by_severity = {sev.value: count for sev, count in severity_result.all()}

    avg_risk = await db.scalar(
        select(func.avg(Analysis.risk_score)).where(Analysis.risk_score.is_not(None))
    )
    average_risk_score = float(avg_risk) if avg_risk else 0.0

    lang_result = await db.execute(
        select(Repository.language, func.count(Repository.id))
        .where(Repository.language.is_not(None))
        .group_by(Repository.language)
        .order_by(func.count(Repository.id).desc())
        .limit(10)
    )
    top_languages = [{"language": lang, "count": count} for lang, count in lang_result.all()]

    recent_analyses_result = await db.execute(
        select(Analysis)
        .options(selectinload(Analysis.findings))
        .order_by(Analysis.started_at.desc().nullslast())
        .limit(10)
    )
    recent_analyses = recent_analyses_result.scalars().all()

    return StatsResponse(
        total_repositories=total_repos,
        total_analyses=total_analyses,
        analyses_by_status=analyses_by_status,
        analyses_by_risk_level=analyses_by_risk_level,
        findings_by_category=findings_by_category,
        findings_by_severity=findings_by_severity,
        average_risk_score=average_risk_score,
        top_languages=top_languages,
        recent_analyses=recent_analyses,
    )