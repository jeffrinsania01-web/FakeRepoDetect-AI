import enum
import uuid
from datetime import datetime

from sqlalchemy import String, Text, Integer, Float, DateTime, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.session import Base


class RepositoryStatus(str, enum.Enum):
    PENDING = "pending"
    CLONED = "cloned"
    ANALYZING = "analyzing"
    COMPLETED = "completed"
    FAILED = "failed"


class AnalysisStatus(str, enum.Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class RiskLevel(str, enum.Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"
    UNKNOWN = "unknown"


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


class Repository(Base):
    __tablename__ = "repositories"

    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True,
        default=uuid.uuid4,
    )

    github_id: Mapped[int] = mapped_column(
        Integer,
        unique=True,
        nullable=False,
    )

    full_name: Mapped[str] = mapped_column(String(255), nullable=False)
    html_url: Mapped[str] = mapped_column(String(500), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    language: Mapped[str | None] = mapped_column(String(100), nullable=True)

    stars: Mapped[int] = mapped_column(Integer, default=0)
    forks: Mapped[int] = mapped_column(Integer, default=0)

    owner: Mapped[str | None] = mapped_column(String(255), nullable=True)

    status: Mapped[RepositoryStatus] = mapped_column(
        default=RepositoryStatus.PENDING
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime,
        default=datetime.utcnow,
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime,
        default=datetime.utcnow,
        onupdate=datetime.utcnow,
    )

    analyses: Mapped[list["Analysis"]] = relationship(
        back_populates="repository",
        cascade="all, delete-orphan",
    )


class Analysis(Base):
    __tablename__ = "analyses"

    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True,
        default=uuid.uuid4,
    )

    repository_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("repositories.id"),
        nullable=False,
    )

    commit_sha: Mapped[str] = mapped_column(
        String(255),
        default="latest",
    )

    status: Mapped[AnalysisStatus] = mapped_column(
        default=AnalysisStatus.PENDING
    )

    risk_level: Mapped[RiskLevel] = mapped_column(
        default=RiskLevel.UNKNOWN
    )

    risk_score: Mapped[float | None] = mapped_column(
        Float,
        nullable=True,
    )

    started_at: Mapped[datetime | None] = mapped_column(
        DateTime,
        nullable=True,
    )

    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime,
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime,
        default=datetime.utcnow,
    )

    repository: Mapped["Repository"] = relationship(
        back_populates="analyses"
    )

    findings: Mapped[list["Finding"]] = relationship(
        back_populates="analysis",
        cascade="all, delete-orphan",
    )


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True,
        default=uuid.uuid4,
    )

    analysis_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("analyses.id"),
        nullable=False,
    )

    category: Mapped[FindingCategory] = mapped_column(
        default=FindingCategory.SUSPICIOUS_PATTERN
    )

    severity: Mapped[FindingSeverity] = mapped_column(
        default=FindingSeverity.INFO
    )

    file_path: Mapped[str] = mapped_column(
        String(500),
        default="",
    )

    line_number: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
    )

    description: Mapped[str] = mapped_column(
        Text,
        default="",
    )

    evidence: Mapped[str] = mapped_column(
        Text,
        default="",
    )

    recommendation: Mapped[str] = mapped_column(
        Text,
        default="",
    )

    confidence: Mapped[float | None] = mapped_column(
        Float,
        nullable=True,
    )

    analysis: Mapped["Analysis"] = relationship(
        back_populates="findings"
    )


class Report(Base):
    __tablename__ = "reports"

    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True,
        default=uuid.uuid4,
    )

    analysis_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("analyses.id"),
        nullable=False,
    )

    title: Mapped[str] = mapped_column(
        String(255),
        default="Analysis Report",
    )

    content: Mapped[str] = mapped_column(
        Text,
        default="",
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime,
        default=datetime.utcnow,
    )


__all__ = [
    "Repository",
    "RepositoryStatus",
    "Analysis",
    "AnalysisStatus",
    "Finding",
    "FindingCategory",
    "FindingSeverity",
    "RiskLevel",
    "Report",
]