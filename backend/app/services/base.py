from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional
from dataclasses import dataclass
from uuid import UUID

from app.schemas import FindingCategory, FindingSeverity


@dataclass
class FindingResult:
    category: FindingCategory
    severity: FindingSeverity
    title: str
    description: str
    file_path: Optional[str] = None
    line_start: Optional[int] = None
    line_end: Optional[int] = None
    code_snippet: Optional[str] = None
    rule_id: Optional[str] = None
    tool: Optional[str] = None
    confidence: Optional[float] = None
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


@dataclass
class AnalysisResult:
    findings: List[FindingResult]
    summary: Dict[str, Any]
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class BaseAnalyzer(ABC):
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.enabled = self.config.get("enabled", True)

    @abstractmethod
    async def analyze(self, repo_path: str, **kwargs) -> AnalysisResult:
        pass

    @abstractmethod
    def get_supported_languages(self) -> List[str]:
        pass

    def is_enabled(self) -> bool:
        return self.enabled

    def update_config(self, config: Dict[str, Any]):
        self.config.update(config)
        self.enabled = self.config.get("enabled", True)