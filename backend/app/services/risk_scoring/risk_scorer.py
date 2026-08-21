from typing import List, Dict, Any, Optional
from dataclasses import dataclass, field
from enum import Enum

from app.services.base import FindingResult
from app.schemas import FindingCategory, FindingSeverity, RiskLevel
from app.core.config import settings
from app.utils.logging import get_logger

logger = get_logger(__name__)


@dataclass
class CategoryScore:
    category: FindingCategory
    score: float
    max_score: float
    findings_count: int
    weight: float
    weighted_score: float


@dataclass
class RiskScoreResult:
    overall_score: float
    risk_level: RiskLevel
    category_scores: List[CategoryScore]
    severity_distribution: Dict[str, int]
    top_findings: List[FindingResult]
    confidence: float
    metadata: Dict[str, Any] = field(default_factory=dict)


class RiskScorer:
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.weights = self.config.get("weights", settings.RISK_WEIGHTS)
        self.thresholds = self.config.get("thresholds", settings.RISK_THRESHOLDS)
        self.severity_weights = {
            FindingSeverity.INFO: 0.1,
            FindingSeverity.LOW: 0.3,
            FindingSeverity.MEDIUM: 0.5,
            FindingSeverity.HIGH: 0.8,
            FindingSeverity.CRITICAL: 1.0,
        }

    def calculate_risk(self, findings: List[FindingResult]) -> RiskScoreResult:
        if not findings:
            return RiskScoreResult(
                overall_score=0.0,
                risk_level=RiskLevel.LOW,
                category_scores=[],
                severity_distribution={},
                top_findings=[],
                confidence=1.0,
            )

        category_scores = self._calculate_category_scores(findings)
        overall_score = self._calculate_overall_score(category_scores)
        risk_level = self._determine_risk_level(overall_score)
        severity_dist = self._calculate_severity_distribution(findings)
        top_findings = self._get_top_findings(findings)
        confidence = self._calculate_confidence(findings, category_scores)

        return RiskScoreResult(
            overall_score=overall_score,
            risk_level=risk_level,
            category_scores=category_scores,
            severity_distribution=severity_dist,
            top_findings=top_findings,
            confidence=confidence,
            metadata={
                "total_findings": len(findings),
                "weights_used": self.weights,
                "thresholds_used": self.thresholds,
            },
        )

    def _calculate_category_scores(self, findings: List[FindingResult]) -> List[CategoryScore]:
        category_findings: Dict[FindingCategory, List[FindingResult]] = {}
        for f in findings:
            if f.category not in category_findings:
                category_findings[f.category] = []
            category_findings[f.category].append(f)

        # Map FindingCategory to weight keys
        category_to_weight_key = {
            FindingCategory.SECRET: "secrets",
            FindingCategory.OBFUSCATION: "obfuscation",
            FindingCategory.NETWORK: "network_behavior",
            FindingCategory.DEPENDENCY: "dependencies",
            FindingCategory.SUSPICIOUS_PATTERN: "suspicious_patterns",
            FindingCategory.STATIC_ANALYSIS: "static_analysis",
            FindingCategory.LLM_ANALYSIS: "llm_analysis",
        }

        category_scores = []
        for category, cat_findings in category_findings.items():
            weight_key = category_to_weight_key.get(category, category.value)
            weight = self.weights.get(weight_key, 0.0)
            if weight == 0:
                continue

            cat_score = self._calculate_category_score(cat_findings)
            max_score = self._calculate_max_possible_score(category, len(cat_findings))
            weighted = cat_score * weight

            category_scores.append(CategoryScore(
                category=category,
                score=cat_score,
                max_score=max_score,
                findings_count=len(cat_findings),
                weight=weight,
                weighted_score=weighted,
            ))

        return category_scores

    def _calculate_category_score(self, findings: List[FindingResult]) -> float:
        if not findings:
            return 0.0

        total_weighted = 0.0
        for f in findings:
            severity_weight = self.severity_weights.get(f.severity, 0.5)
            confidence = f.confidence or 0.5
            total_weighted += severity_weight * confidence

        max_possible = len(findings) * 1.0
        return min(total_weighted / max_possible, 1.0) if max_possible > 0 else 0.0

    def _calculate_max_possible_score(self, category: FindingCategory, count: int) -> float:
        return count * 1.0

    def _calculate_overall_score(self, category_scores: List[CategoryScore]) -> float:
        if not category_scores:
            return 0.0

        total_weighted = sum(cs.weighted_score for cs in category_scores)
        total_weight = sum(cs.weight for cs in category_scores)

        if total_weight == 0:
            return 0.0

        return min(total_weighted / total_weight, 1.0)

    def _determine_risk_level(self, score: float) -> RiskLevel:
        if score >= self.thresholds.get("critical", 0.9):
            return RiskLevel.CRITICAL
        elif score >= self.thresholds.get("high", 0.7):
            return RiskLevel.HIGH
        elif score >= self.thresholds.get("medium", 0.5):
            return RiskLevel.MEDIUM
        elif score >= self.thresholds.get("low", 0.3):
            return RiskLevel.LOW
        else:
            return RiskLevel.LOW

    def _calculate_severity_distribution(self, findings: List[FindingResult]) -> Dict[str, int]:
        dist = {sev.value: 0 for sev in FindingSeverity}
        for f in findings:
            dist[f.severity.value] += 1
        return dist

    def _get_top_findings(self, findings: List[FindingResult], limit: int = 10) -> List[FindingResult]:
        sorted_findings = sorted(
            findings,
            key=lambda f: (
                self.severity_weights.get(f.severity, 0) * (f.confidence or 0)
            ),
            reverse=True,
        )
        return sorted_findings[:limit]

    def _calculate_confidence(self, findings: List[FindingResult], category_scores: List[CategoryScore]) -> float:
        if not findings:
            return 1.0

        avg_confidence = sum(f.confidence or 0.5 for f in findings) / len(findings)
        coverage = len(category_scores) / len(FindingCategory) if FindingCategory else 0

        return (avg_confidence * 0.7) + (coverage * 0.3)