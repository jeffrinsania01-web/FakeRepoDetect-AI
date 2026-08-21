import asyncio
import time
from typing import Dict, Any, List, Optional
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

from app.services.base import FindingResult, AnalysisResult
from app.services.collection import GitHubCollector
from app.services.preprocessing import RepositoryPreprocessor
from app.services.static_analysis import StaticAnalyzer, SecurityPatternAnalyzer
from app.services.secret_detection import SecretDetector
from app.services.obfuscation_detection import ObfuscationDetector
from app.services.network_detection import NetworkDetector
from app.services.dependency_analysis import DependencyAnalyzer
from app.services.suspicious_patterns import PatternDetector
from app.services.risk_scoring import RiskScorer, RiskScoreResult
from app.services.llm_analysis import LLMAnalyzer
from app.services.explainability import Explainer, ExplanationResult
from app.core.config import settings
from app.utils.logging import get_logger
from app.db.session import get_session
from app.models import Repository, Analysis, Finding, FindingCategory, FindingSeverity, RiskLevel, AnalysisStatus, Report
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

logger = get_logger(__name__)


@dataclass
class AnalysisContext:
    repository_id: UUID
    analysis_id: UUID
    repo_path: str
    repo_info: Dict[str, Any]
    config: Dict[str, Any]


class AnalysisOrchestrator:
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.collector = GitHubCollector()
        self.preprocessor = RepositoryPreprocessor(self.config.get("preprocessing", {}))
        self.static_analyzer = StaticAnalyzer(self.config.get("static_analysis", {}))
        self.security_analyzer = SecurityPatternAnalyzer(self.config.get("security_analysis", {}))
        self.secret_detector = SecretDetector(self.config.get("secret_detection", {}))
        self.obfuscation_detector = ObfuscationDetector(self.config.get("obfuscation_detection", {}))
        self.network_detector = NetworkDetector(self.config.get("network_detection", {}), project_root=Path.cwd())
        self.dependency_analyzer = DependencyAnalyzer(self.config.get("dependency_analysis", {}))
        self.pattern_detector = PatternDetector(self.config.get("suspicious_patterns", {}))
        self.risk_scorer = RiskScorer(self.config.get("risk_scoring", {}))
        self.llm_analyzer = LLMAnalyzer(self.config.get("llm_analysis", {}))
        self.explainer = Explainer(self.config.get("explainability", {}))

        self.analyzers = [
            ("static_analysis", self.static_analyzer),
            ("security_analysis", self.security_analyzer),
            ("secret_detection", self.secret_detector),
            ("obfuscation_detection", self.obfuscation_detector),
            ("network_detection", self.network_detector),
            ("dependency_analysis", self.dependency_analyzer),
            ("suspicious_patterns", self.pattern_detector),
        ]

    async def run_analysis(
        self,
        repository_id: UUID,
        analysis_id: UUID,
        repo_path: str,
        repo_info: Dict[str, Any],
        db: AsyncSession,
    ) -> Dict[str, Any]:
        context = AnalysisContext(
            repository_id=repository_id,
            analysis_id=analysis_id,
            repo_path=repo_path,
            repo_info=repo_info,
            config=self.config,
        )

        await self._update_analysis_status(db, analysis_id, AnalysisStatus.RUNNING)
        start_time = time.time()

        try:
            all_findings = []
            analysis_details = {}

            for name, analyzer in self.analyzers:
                if not analyzer.is_enabled():
                    logger.info("Analyzer disabled, skipping", analyzer=name)
                    continue

                logger.info("Running analyzer", analyzer=name, analysis_id=str(analysis_id))
                analyzer_start = time.time()

                try:
                    result = await analyzer.analyze(repo_path)
                    all_findings.extend(result.findings)
                    analysis_details[name] = {
                        "findings_count": len(result.findings),
                        "duration_seconds": time.time() - analyzer_start,
                        "summary": result.summary,
                    }
                    logger.info("Analyzer completed", analyzer=name, findings=len(result.findings))
                except Exception as e:
                    logger.error("Analyzer failed", analyzer=name, error=str(e))
                    analysis_details[name] = {
                        "error": str(e),
                        "duration_seconds": time.time() - analyzer_start,
                    }

            if settings.ENABLE_LLM_ANALYSIS and self.llm_analyzer.client:
                logger.info("Running LLM analysis", analysis_id=str(analysis_id))
                llm_start = time.time()
                try:
                    llm_result = await self.llm_analyzer.analyze(repo_path, all_findings)
                    all_findings.extend(llm_result.findings)
                    analysis_details["llm_analysis"] = {
                        "findings_count": len(llm_result.findings),
                        "duration_seconds": time.time() - llm_start,
                        "summary": llm_result.summary,
                    }
                except Exception as e:
                    logger.error("LLM analysis failed", error=str(e))
                    analysis_details["llm_analysis"] = {"error": str(e)}

            risk_result = self.risk_scorer.calculate_risk(all_findings)

            explanation = None
            if settings.ENABLE_EXPLAINABILITY:
                logger.info("Generating explanation", analysis_id=str(analysis_id))
                try:
                    explanation = self.explainer.generate_explanation(risk_result, all_findings, repo_info)
                except Exception as e:
                    logger.error("Explanation generation failed", error=str(e))

            await self._save_findings(db, analysis_id, all_findings)
            await self._update_analysis_complete(
                db, analysis_id, risk_result, analysis_details, time.time() - start_time
            )

            if explanation:
                await self._save_report(db, analysis_id, explanation, risk_result)

            await db.commit()

            return {
                "analysis_id": str(analysis_id),
                "status": "completed",
                "risk_score": risk_result.overall_score,
                "risk_level": risk_result.risk_level.value,
                "findings_count": len(all_findings),
                "duration_seconds": time.time() - start_time,
                "details": analysis_details,
            }

        except Exception as e:
            logger.error("Analysis failed", analysis_id=str(analysis_id), error=str(e))
            await self._update_analysis_failed(db, analysis_id, str(e))
            await db.commit()
            raise

    async def _save_findings(self, db: AsyncSession, analysis_id: UUID, findings: List[FindingResult]):
        for finding in findings:
            db_finding = Finding(
                analysis_id=analysis_id,
                category=finding.category,
                severity=finding.severity,
                title=finding.title,
                description=finding.description,
                file_path=finding.file_path,
                line_start=finding.line_start,
                line_end=finding.line_end,
                code_snippet=finding.code_snippet,
                rule_id=finding.rule_id,
                tool=finding.tool,
                confidence=finding.confidence,
                metadata=finding.metadata or {},
            )
            db.add(db_finding)

    async def _update_analysis_status(self, db: AsyncSession, analysis_id: UUID, status: AnalysisStatus):
        result = await db.execute(select(Analysis).where(Analysis.id == analysis_id))
        analysis = result.scalar_one_or_none()
        if analysis:
            analysis.status = status
            if status == AnalysisStatus.RUNNING:
                from datetime import datetime
                analysis.started_at = datetime.utcnow()

    async def _update_analysis_complete(
        self,
        db: AsyncSession,
        analysis_id: UUID,
        risk_result: RiskScoreResult,
        details: Dict[str, Any],
        duration: float,
    ):
        result = await db.execute(select(Analysis).where(Analysis.id == analysis_id))
        analysis = result.scalar_one_or_none()
        if analysis:
            from datetime import datetime
            analysis.status = AnalysisStatus.COMPLETED
            analysis.completed_at = datetime.utcnow()
            analysis.duration_seconds = duration
            analysis.risk_score = risk_result.overall_score
            analysis.risk_level = risk_result.risk_level
            analysis.details = details
            analysis.summary = f"Analysis completed with {risk_result.risk_level.value} risk ({risk_result.overall_score:.2%})"

    async def _update_analysis_failed(self, db: AsyncSession, analysis_id: UUID, error: str):
        result = await db.execute(select(Analysis).where(Analysis.id == analysis_id))
        analysis = result.scalar_one_or_none()
        if analysis:
            from datetime import datetime
            analysis.status = AnalysisStatus.FAILED
            analysis.completed_at = datetime.utcnow()
            analysis.error_message = error

    async def _save_report(
        self,
        db: AsyncSession,
        analysis_id: UUID,
        explanation: ExplanationResult,
        risk_result: RiskScoreResult,
    ):
        report = Report(
            analysis_id=analysis_id,
            executive_summary=explanation.executive_summary,
            technical_summary=explanation.technical_summary,
            risk_factors=explanation.risk_factors,
            recommendations=explanation.recommendations,
            explanation={
                "feature_importance": [
                    {"feature": fi.feature, "importance": fi.importance, "description": fi.description, "category": fi.category}
                    for fi in explanation.feature_importance
                ],
                "category_explanations": explanation.category_explanations,
            },
            charts_data=explanation.charts_data,
            html_content=explanation.html_content,
        )
        db.add(report)