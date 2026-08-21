from uuid import UUID
from datetime import datetime

from pydantic import BaseModel, ConfigDict


class RepositoryCreate(BaseModel):
    github_id: int
    full_name: str
    html_url: str
    description: str | None = None
    language: str | None = None
    stars: int = 0
    forks: int = 0
    owner: str | None = None


class RepositoryUpdate(BaseModel):
    description: str | None = None
    language: str | None = None
    stars: int | None = None
    forks: int | None = None
    owner: str | None = None
    status: str | None = None


class RepositoryResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    github_id: int
    full_name: str
    html_url: str
    description: str | None = None
    language: str | None = None
    stars: int
    forks: int
    owner: str | None = None
    status: str
    created_at: datetime
    updated_at: datetime


class RepositoryListResponse(BaseModel):
    items: list[RepositoryResponse]
    total: int
    page: int
    page_size: int
    total_pages: int


class AnalyzeRequest(BaseModel):
    commit_sha: str | None = None


class AnalyzeResponse(BaseModel):
    analysis_id: UUID
    status: str
    message: str