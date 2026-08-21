from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, or_
from sqlalchemy.orm import selectinload
from uuid import UUID
from typing import List, Optional

from app.db.session import get_session
from app.models import Repository, RepositoryStatus
from app.schemas import (
    RepositoryCreate, RepositoryUpdate, RepositoryResponse, RepositoryListResponse,
    AnalyzeRequest, AnalyzeResponse
)

router = APIRouter()


@router.post("", response_model=RepositoryResponse, status_code=201)
async def create_repository(
    repository: RepositoryCreate,
    db: AsyncSession = Depends(get_session),
):
    existing = await db.execute(
        select(Repository).where(Repository.github_id == repository.github_id)
    )
    if existing.scalar_one_or_none():
        raise HTTPException(status_code=409, detail="Repository already exists")

    db_repo = Repository(**repository.model_dump())
    db.add(db_repo)
    await db.commit()
    await db.refresh(db_repo)
    return db_repo


@router.get("", response_model=RepositoryListResponse)
async def list_repositories(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    status: Optional[RepositoryStatus] = None,
    language: Optional[str] = None,
    owner: Optional[str] = None,
    search: Optional[str] = None,
    db: AsyncSession = Depends(get_session),
):
    query = select(Repository)

    if status:
        query = query.where(Repository.status == status)
    if language:
        query = query.where(Repository.language == language)
    if owner:
        query = query.where(Repository.owner.ilike(f"%{owner}%"))
    if search:
        query = query.where(
            or_(
                Repository.full_name.ilike(f"%{search}%"),
                Repository.description.ilike(f"%{search}%"),
            )
        )

    total_query = select(func.count()).select_from(query.subquery())
    total = await db.scalar(total_query) or 0

    query = query.order_by(Repository.updated_at.desc())
    query = query.offset((page - 1) * page_size).limit(page_size)

    result = await db.execute(query)
    repositories = result.scalars().all()

    return RepositoryListResponse(
        items=repositories,
        total=total,
        page=page,
        page_size=page_size,
        total_pages=(total + page_size - 1) // page_size,
    )


@router.get("/{repository_id}", response_model=RepositoryResponse)
async def get_repository(
    repository_id: UUID,
    db: AsyncSession = Depends(get_session),
):
    result = await db.execute(
        select(Repository).where(Repository.id == repository_id)
    )
    repository = result.scalar_one_or_none()
    if not repository:
        raise HTTPException(status_code=404, detail="Repository not found")
    return repository


@router.patch("/{repository_id}", response_model=RepositoryResponse)
async def update_repository(
    repository_id: UUID,
    update_data: RepositoryUpdate,
    db: AsyncSession = Depends(get_session),
):
    result = await db.execute(
        select(Repository).where(Repository.id == repository_id)
    )
    repository = result.scalar_one_or_none()
    if not repository:
        raise HTTPException(status_code=404, detail="Repository not found")

    for field, value in update_data.model_dump(exclude_unset=True).items():
        setattr(repository, field, value)

    await db.commit()
    await db.refresh(repository)
    return repository


@router.delete("/{repository_id}", status_code=204)
async def delete_repository(
    repository_id: UUID,
    db: AsyncSession = Depends(get_session),
):
    result = await db.execute(
        select(Repository).where(Repository.id == repository_id)
    )
    repository = result.scalar_one_or_none()
    if not repository:
        raise HTTPException(status_code=404, detail="Repository not found")

    await db.delete(repository)
    await db.commit()


@router.post("/{repository_id}/analyze", response_model=AnalyzeResponse)
async def trigger_analysis(
    repository_id: UUID,
    request: AnalyzeRequest,
    db: AsyncSession = Depends(get_session),
):
    result = await db.execute(
        select(Repository).where(Repository.id == repository_id)
    )
    repository = result.scalar_one_or_none()
    if not repository:
        raise HTTPException(status_code=404, detail="Repository not found")

    from app.models import Analysis, AnalysisStatus
    analysis = Analysis(
        repository_id=repository_id,
        commit_sha=request.commit_sha or "latest",
        status=AnalysisStatus.PENDING,
    )
    db.add(analysis)
    await db.commit()
    await db.refresh(analysis)

    return AnalyzeResponse(
        analysis_id=analysis.id,
        status=analysis.status,
        message="Analysis queued successfully",
    )