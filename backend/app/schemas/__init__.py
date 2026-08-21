import enum

from pydantic import BaseModel

from app.schemas.analysis import (
    AnalysisRequest,
    Finding,
    RiskScore,
    AnalysisResponse,
    AnalysisListResponse,
    AnalysisUpdate,
)

from app.schemas.finding import (
    FindingResponse,
    FindingListResponse,
)

from app.schemas.repository import (
    RepositoryCreate,
    RepositoryUpdate,
    RepositoryResponse,
    RepositoryListResponse,
    AnalyzeRequest,
    AnalyzeResponse,
)

from app.schemas.report import (
    ReportResponse,
    ReportCreate,
)

from app.schemas.search import (
    SearchRequest,
    SearchResponse,
)

from app.schemas.stats import (
    StatsResponse,
)


class HealthResponse(BaseModel):
    status: str
    version: str
    environment: str
    database: str
    redis: str


class FindingCategory(str, enum.Enum):
    SECRET = "secret"
    OBFUSCATION = "obfuscation"
    NETWORK = "network"
    DEPENDENCY = "dependency"
    SUSPICIOUS_PATTERN = "suspicious_pattern"
    STATIC_ANALYSIS = "static_analysis"
    LLM_ANALYSIS = "llm_analysis"


class FindingSeverity(str, enum.Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class RiskLevel(str, enum.Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"
    UNKNOWN = "unknown"


__all__ = [
    # Analysis
    "AnalysisRequest",
    "Finding",
    "RiskScore",
    "AnalysisResponse",
    "AnalysisListResponse",
    "AnalysisUpdate",

    # Finding
    "FindingResponse",
    "FindingListResponse",

    # Repository
    "RepositoryCreate",
    "RepositoryUpdate",
    "RepositoryResponse",
    "RepositoryListResponse",
    "AnalyzeRequest",
    "AnalyzeResponse",

    # Report
    "ReportResponse",
    "ReportCreate",

    # Search
    "SearchRequest",
    "SearchResponse",

    # Statistics
    "StatsResponse",

    # Health
    "HealthResponse",

    # Enums
    "FindingCategory",
    "FindingSeverity",
    "RiskLevel",
]