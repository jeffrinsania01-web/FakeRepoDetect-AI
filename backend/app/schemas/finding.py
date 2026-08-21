from uuid import UUID

from pydantic import BaseModel, ConfigDict


class FindingResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    analysis_id: UUID

    category: str
    severity: str

    file_path: str
    line_number: int | None = None

    description: str
    evidence: str
    recommendation: str

    confidence: float | None = None


class FindingListResponse(BaseModel):
    items: list[FindingResponse]
    total: int


__all__ = [
    "FindingResponse",
    "FindingListResponse",
]