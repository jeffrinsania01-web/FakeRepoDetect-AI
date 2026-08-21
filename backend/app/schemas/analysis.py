from pydantic import BaseModel, ConfigDict, HttpUrl
from uuid import UUID
from datetime import datetime


class AnalysisRequest(BaseModel):
    repo_url: HttpUrl


class Finding(BaseModel):
    category: str
    severity: str
    file_path: str
    line_number: int | None = None
    description: str
    evidence: str
    recommendation: str


class RiskScore(BaseModel):
    overall: float
    breakdown: dict[str, float]
    level: str
    explanation: str


class AnalysisResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID | None = None
    task_id: str | None = None
    repo_url: str | None = None
    repo_name: str | None = None

    risk_score: RiskScore | None = None
    findings: list[Finding] = []

    llm_analysis: str | None = None
    summary: str | None = None
    status: str


class AnalysisListResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    items: list[AnalysisResponse]
    total: int
    page: int
    page_size: int
    total_pages: int


class AnalysisUpdate(BaseModel):
    status: str | None = None
    risk_level: str | None = None
    risk_score: float | None = None
    llm_analysis: str | None = None
    summary: str | None = None
    completed_at: datetime | None = None