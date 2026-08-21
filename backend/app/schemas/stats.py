from pydantic import BaseModel, ConfigDict
from typing import Any

from app.schemas.analysis import AnalysisResponse


class StatsResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    total_repositories: int
    total_analyses: int

    analyses_by_status: dict[str, int]
    analyses_by_risk_level: dict[str, int]

    findings_by_category: dict[str, int]
    findings_by_severity: dict[str, int]

    average_risk_score: float

    top_languages: list[dict[str, Any]]

    recent_analyses: list[AnalysisResponse]