import json
from typing import List, Dict, Any, Optional
from dataclasses import dataclass, field
from pathlib import Path

from app.services.base import FindingResult
from app.services.risk_scoring.risk_scorer import RiskScoreResult, CategoryScore
from app.schemas import FindingCategory, FindingSeverity, RiskLevel
from app.core.config import settings
from app.utils.logging import get_logger

logger = get_logger(__name__)


@dataclass
class ExplanationConfig:
    enable_shap: bool = True
    enable_lime: bool = True
    max_features: int = 10
    templates_dir: str = "templates"
    output_dir: str = "reports"


@dataclass
class FeatureImportance:
    feature: str
    importance: float
    description: str
    category: str


@dataclass
class ExplanationResult:
    executive_summary: str
    technical_summary: str
    risk_factors: List[Dict[str, Any]]
    recommendations: List[str]
    feature_importance: List[FeatureImportance]
    category_explanations: Dict[str, str]
    charts_data: Dict[str, Any]
    html_content: Optional[str] = None


class Explainer:
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.expl_config = ExplanationConfig(**self.config.get("explainability", {}))

    def generate_explanation(
        self,
        risk_result: RiskScoreResult,
        findings: List[FindingResult],
        repo_info: Dict[str, Any] = None,
    ) -> ExplanationResult:
        feature_importance = self._extract_feature_importance(risk_result, findings)
        risk_factors = self._build_risk_factors(risk_result, findings)
        recommendations = self._generate_recommendations(risk_result, findings)
        category_explanations = self._explain_categories(risk_result)
        charts_data = self._prepare_charts_data(risk_result, findings)
        executive_summary = self._generate_executive_summary(risk_result, repo_info)
        technical_summary = self._generate_technical_summary(risk_result, findings)

        return ExplanationResult(
            executive_summary=executive_summary,
            technical_summary=technical_summary,
            risk_factors=risk_factors,
            recommendations=recommendations,
            feature_importance=feature_importance,
            category_explanations=category_explanations,
            charts_data=charts_data,
        )

    def _extract_feature_importance(
        self,
        risk_result: RiskScoreResult,
        findings: List[FindingResult],
    ) -> List[FeatureImportance]:
        importance = []

        for cat_score in risk_result.category_scores:
            cat_findings = [f for f in findings if f.category == cat_score.category]
            if not cat_findings:
                continue

            top_finding = max(cat_findings, key=lambda f: self._get_severity_weight(f.severity) * (f.confidence or 0.5))

            importance.append(FeatureImportance(
                feature=f"{cat_score.category.value}_risk",
                importance=cat_score.weighted_score,
                description=f"{cat_score.category.value.replace('_', ' ').title()} contributed {cat_score.weighted_score:.2%} to overall risk",
                category=cat_score.category.value,
            ))

            if top_finding.rule_id:
                importance.append(FeatureImportance(
                    feature=top_finding.rule_id,
                    importance=self._get_severity_weight(top_finding.severity) * (top_finding.confidence or 0.5),
                    description=f"Top finding: {top_finding.title}",
                    category=top_finding.category.value,
                ))

        importance.sort(key=lambda x: x.importance, reverse=True)
        return importance[:self.expl_config.max_features]

    def _get_severity_weight(self, severity: FindingSeverity) -> float:
        weights = {
            FindingSeverity.CRITICAL: 1.0,
            FindingSeverity.HIGH: 0.8,
            FindingSeverity.MEDIUM: 0.5,
            FindingSeverity.LOW: 0.3,
            FindingSeverity.INFO: 0.1,
        }
        return weights.get(severity, 0.5)

    def _build_risk_factors(
        self,
        risk_result: RiskScoreResult,
        findings: List[FindingResult],
    ) -> List[Dict[str, Any]]:
        factors = []

        for cat_score in risk_result.category_scores:
            cat_findings = [f for f in findings if f.category == cat_score.category]
            if not cat_findings:
                continue

            severity_counts = {}
            for f in cat_findings:
                severity_counts[f.severity.value] = severity_counts.get(f.severity.value, 0) + 1

            factors.append({
                "category": cat_score.category.value,
                "weight": cat_score.weight,
                "score": cat_score.score,
                "weighted_score": cat_score.weighted_score,
                "findings_count": cat_score.findings_count,
                "severity_distribution": severity_counts,
                "top_finding": cat_findings[0].title if cat_findings else None,
            })

        factors.sort(key=lambda x: x["weighted_score"], reverse=True)
        return factors

    def _generate_recommendations(
        self,
        risk_result: RiskScoreResult,
        findings: List[FindingResult],
    ) -> List[str]:
        recommendations = []

        if risk_result.risk_level in [RiskLevel.CRITICAL, RiskLevel.HIGH]:
            recommendations.append("Immediate investigation required - repository shows strong indicators of malicious activity")
            recommendations.append("Do not execute any code from this repository")
            recommendations.append("Block repository access in CI/CD pipelines")

        category_map = {cs.category: cs for cs in risk_result.category_scores}

        if FindingCategory.SECRET in category_map and category_map[FindingCategory.SECRET].score > 0.3:
            recommendations.append("Rotate all exposed secrets and API keys immediately")
            recommendations.append("Audit access logs for unauthorized usage of compromised credentials")

        if FindingCategory.OBFUSCATION in category_map and category_map[FindingCategory.OBFUSCATION].score > 0.3:
            recommendations.append("Manually review obfuscated code sections for hidden functionality")
            recommendations.append("Deobfuscate suspicious code before any further analysis")

        if FindingCategory.NETWORK in category_map and category_map[FindingCategory.NETWORK].score > 0.3:
            recommendations.append("Block network connections to identified suspicious domains/IPs")
            recommendations.append("Monitor for command-and-control communications")

        if FindingCategory.DEPENDENCY in category_map and category_map[FindingCategory.DEPENDENCY].score > 0.3:
            recommendations.append("Update vulnerable dependencies to patched versions")
            recommendations.append("Review dependency tree for supply chain attacks")

        if FindingCategory.SUSPICIOUS_PATTERN in category_map and category_map[FindingCategory.SUSPICIOUS_PATTERN].score > 0.3:
            recommendations.append("Manually review flagged suspicious patterns for false positives")
            recommendations.append("Check for known malware signatures matching detected patterns")

        if not recommendations:
            recommendations.append("No critical issues found - routine monitoring recommended")

        return recommendations

    def _explain_categories(self, risk_result: RiskScoreResult) -> Dict[str, str]:
        explanations = {
            FindingCategory.SECRET.value: "Secrets detection identifies exposed API keys, passwords, tokens, and other sensitive credentials that could be used for unauthorized access.",
            FindingCategory.OBFUSCATION.value: "Obfuscation detection finds code that has been deliberately made difficult to understand, often to hide malicious functionality.",
            FindingCategory.NETWORK.value: "Network behavior detection identifies suspicious network connections, C2 communications, data exfiltration attempts, and download activities.",
            FindingCategory.DEPENDENCY.value: "Dependency analysis checks for known vulnerabilities in third-party packages and identifies supply chain risks.",
            FindingCategory.SUSPICIOUS_PATTERN.value: "Suspicious pattern detection uses signature-based rules to identify known malicious code patterns.",
            FindingCategory.STATIC_ANALYSIS.value: "Static analysis examines code structure for security vulnerabilities, code quality issues, and dangerous patterns.",
            FindingCategory.LLM_ANALYSIS.value: "LLM-assisted analysis uses AI to understand code semantics and identify sophisticated malicious patterns.",
        }

        result = {}
        for cat_score in risk_result.category_scores:
            result[cat_score.category.value] = explanations.get(
                cat_score.category.value,
                f"Analysis of {cat_score.category.value.replace('_', ' ')} patterns."
            )

        return result

    def _prepare_charts_data(
        self,
        risk_result: RiskScoreResult,
        findings: List[FindingResult],
    ) -> Dict[str, Any]:
        return {
            "risk_score_gauge": {
                "value": risk_result.overall_score,
                "thresholds": {
                    "low": 0.3,
                    "medium": 0.5,
                    "high": 0.7,
                    "critical": 0.9,
                },
            },
            "category_breakdown": [
                {
                    "category": cs.category.value,
                    "score": cs.score,
                    "weight": cs.weight,
                    "weighted_score": cs.weighted_score,
                    "findings": cs.findings_count,
                }
                for cs in risk_result.category_scores
            ],
            "severity_distribution": risk_result.severity_distribution,
            "findings_by_category": {},
            "timeline": [],
        }

    def _generate_executive_summary(
        self,
        risk_result: RiskScoreResult,
        repo_info: Dict[str, Any] = None,
    ) -> str:
        repo_name = repo_info.get("full_name", "the repository") if repo_info else "the repository"
        risk_level = risk_result.risk_level.value.upper()
        score_pct = f"{risk_result.overall_score:.0%}"

        if risk_result.risk_level == RiskLevel.CRITICAL:
            return (
                f"CRITICAL RISK: {repo_name} has been classified as {risk_level} risk ({score_pct}). "
                f"This repository exhibits multiple strong indicators of malicious activity including "
                f"{len(risk_result.top_findings)} high-confidence findings. "
                f"Immediate action required: do not execute, block access, and investigate thoroughly."
            )
        elif risk_result.risk_level == RiskLevel.HIGH:
            return (
                f"HIGH RISK: {repo_name} has been classified as {risk_level} risk ({score_pct}). "
                f"Significant suspicious patterns detected that warrant immediate investigation. "
                f"Recommend blocking execution and conducting manual code review."
            )
        elif risk_result.risk_level == RiskLevel.MEDIUM:
            return (
                f"MEDIUM RISK: {repo_name} has been classified as {risk_level} risk ({score_pct}). "
                f"Some suspicious indicators found that require further investigation. "
                f"Recommend careful review before use."
            )
        elif risk_result.risk_level == RiskLevel.LOW:
            return (
                f"LOW RISK: {repo_name} has been classified as {risk_level} risk ({score_pct}). "
                f"Minor issues detected but no strong malicious indicators. "
                f"Standard security practices recommended."
            )
        else:
            return (
                f"UNKNOWN RISK: {repo_name} could not be fully assessed. "
                f"Manual review recommended."
            )

    def _generate_technical_summary(
        self,
        risk_result: RiskScoreResult,
        findings: List[FindingResult],
    ) -> str:
        total_findings = len(findings)
        categories_analyzed = len(risk_result.category_scores)
        top_categories = sorted(
            risk_result.category_scores,
            key=lambda x: x.weighted_score,
            reverse=True
        )[:3]

        lines = [
            f"Technical Analysis Summary",
            f"=========================",
            f"",
            f"Overall Risk Score: {risk_result.overall_score:.3f} ({risk_result.risk_level.value.upper()})",
            f"Total Findings: {total_findings}",
            f"Categories Analyzed: {categories_analyzed}",
            f"Analysis Confidence: {risk_result.confidence:.0%}",
            f"",
            f"Top Contributing Categories:",
        ]

        for cat in top_categories:
            lines.append(
                f"  - {cat.category.value}: {cat.weighted_score:.3f} weighted score "
                f"({cat.findings_count} findings, weight: {cat.weight:.0%})"
            )

        lines.append("")
        lines.append("Severity Distribution:")
        for sev, count in risk_result.severity_distribution.items():
            if count > 0:
                lines.append(f"  - {sev.upper()}: {count}")

        if risk_result.top_findings:
            lines.append("")
            lines.append("Top Findings:")
            for i, f in enumerate(risk_result.top_findings[:5], 1):
                lines.append(f"  {i}. [{f.severity.value.upper()}] {f.title} ({f.category.value})")

        return "\n".join(lines)

    def generate_html_report(self, explanation: ExplanationResult) -> str:
        html = f"""
<!DOCTYPE html>
<html>
<head>
    <title>FakeRepoDetect-AI Analysis Report</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; margin: 40px; line-height: 1.6; }}
        .header {{ border-bottom: 2px solid #333; padding-bottom: 20px; margin-bottom: 30px; }}
        .risk-badge {{ display: inline-block; padding: 8px 16px; border-radius: 4px; color: white; font-weight: bold; }}
        .risk-critical {{ background: #dc2626; }}
        .risk-high {{ background: #ea580c; }}
        .risk-medium {{ background: #ca8a04; }}
        .risk-low {{ background: #16a34a; }}
        .risk-unknown {{ background: #6b7280; }}
        .section {{ margin-bottom: 30px; }}
        .finding {{ border-left: 4px solid #3b82f6; padding: 12px; margin: 10px 0; background: #f8fafc; }}
        .finding-critical {{ border-color: #dc2626; }}
        .finding-high {{ border-color: #ea580c; }}
        .finding-medium {{ border-color: #ca8a04; }}
        .finding-low {{ border-color: #16a34a; }}
        .finding-info {{ border-color: #3b82f6; }}
        table {{ width: 100%; border-collapse: collapse; margin: 15px 0; }}
        th, td {{ padding: 10px; text-align: left; border-bottom: 1px solid #e5e7eb; }}
        th {{ background: #f3f4f6; }}
        .chart {{ height: 300px; margin: 20px 0; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>FakeRepoDetect-AI Analysis Report</h1>
        <p>Explainable Malicious GitHub Repository Detection</p>
    </div>

    <div class="section">
        <h2>Executive Summary</h2>
        <p>{explanation.executive_summary}</p>
    </div>

    <div class="section">
        <h2>Risk Factors</h2>
        <table>
            <tr><th>Category</th><th>Weight</th><th>Score</th><th>Weighted Score</th><th>Findings</th></tr>
            {''.join(f'<tr><td>{rf["category"]}</td><td>{rf["weight"]:.0%}</td><td>{rf["score"]:.3f}</td><td>{rf["weighted_score"]:.3f}</td><td>{rf["findings_count"]}</td></tr>' for rf in explanation.risk_factors)}
        </table>
    </div>

    <div class="section">
        <h2>Recommendations</h2>
        <ul>
            {''.join(f'<li>{rec}</li>' for rec in explanation.recommendations)}
        </ul>
    </div>

    <div class="section">
        <h2>Feature Importance</h2>
        <table>
            <tr><th>Feature</th><th>Importance</th><th>Description</th><th>Category</th></tr>
            {''.join(f'<tr><td>{fi.feature}</td><td>{fi.importance:.3f}</td><td>{fi.description}</td><td>{fi.category}</td></tr>' for fi in explanation.feature_importance)}
        </table>
    </div>

    <div class="section">
        <h2>Technical Summary</h2>
        <pre>{explanation.technical_summary}</pre>
    </div>
</body>
</html>
"""
        return html