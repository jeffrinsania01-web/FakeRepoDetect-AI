from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.repository import RepositoryResponse


class SearchRequest(BaseModel):
    query: str | None = None
    filters: dict[str, Any] | None = None
    sort_by: str | None = None
    sort_order: str = "desc"
    page: int = Field(default=1, ge=1)
    page_size: int = Field(default=20, ge=1, le=100)


class SearchResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    items: list[RepositoryResponse]
    total: int
    page: int
    page_size: int
    total_pages: int
    query: str | None = None
    took_ms: float