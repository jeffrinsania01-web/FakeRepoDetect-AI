from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, or_, desc
from typing import List, Optional
import time

from app.db.session import get_session
from app.models import Repository, Analysis, Finding, FindingCategory, FindingSeverity, RiskLevel
from app.schemas import SearchRequest, SearchResponse, RepositoryResponse

router = APIRouter()


@router.post("", response_model=SearchResponse)
async def search_repositories(
    request: SearchRequest,
    db: AsyncSession = Depends(get_session),
):
    start_time = time.time()

    query = select(Repository)

    if request.query:
        query = query.where(
            or_(
                Repository.full_name.ilike(f"%{request.query}%"),
                Repository.description.ilike(f"%{request.query}%"),
                Repository.owner.ilike(f"%{request.query}%"),
            )
        )

    if request.filters:
        if "language" in request.filters:
            query = query.where(Repository.language == request.filters["language"])
        if "owner" in request.filters:
            query = query.where(Repository.owner.ilike(f"%{request.filters['owner']}%"))
        if "min_stars" in request.filters:
            query = query.where(Repository.stars >= request.filters["min_stars"])
        if "is_fork" in request.filters:
            query = query.where(Repository.is_fork == request.filters["is_fork"])

    total_query = select(func.count()).select_from(query.subquery())
    total = await db.scalar(total_query) or 0

    sort_column = getattr(Repository, request.sort_by, Repository.updated_at) if request.sort_by else Repository.updated_at
    if request.sort_order == "asc":
        query = query.order_by(sort_column.asc())
    else:
        query = query.order_by(sort_column.desc())

    query = query.offset((request.page - 1) * request.page_size).limit(request.page_size)

    result = await db.execute(query)
    repositories = result.scalars().all()

    took_ms = (time.time() - start_time) * 1000

    return SearchResponse(
        items=repositories,
        total=total,
        page=request.page,
        page_size=request.page_size,
        total_pages=(total + request.page_size - 1) // request.page_size,
        query=request.query,
        took_ms=took_ms,
    )


@router.get("/suggestions")
async def get_search_suggestions(
    q: str = Query(..., min_length=2),
    limit: int = Query(10, ge=1, le=50),
    db: AsyncSession = Depends(get_session),
):
    query = select(Repository.full_name).where(
        Repository.full_name.ilike(f"%{q}%")
    ).limit(limit)

    result = await db.execute(query)
    suggestions = [row[0] for row in result.all()]

    return {"suggestions": suggestions}