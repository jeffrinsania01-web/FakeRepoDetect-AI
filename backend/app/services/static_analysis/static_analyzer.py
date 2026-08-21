import subprocess
import json
import tempfile
import os
from pathlib import Path
from typing import List, Dict, Any, Optional
from dataclasses import dataclass

from app.services.base import BaseAnalyzer, FindingResult, AnalysisResult
from app.schemas import FindingCategory, FindingSeverity
from app.utils.logging import get_logger

logger = get_logger(__name__)


@dataclass
class StaticAnalysisConfig:
    enable_bandit: bool = True
    enable_semgrep: bool = True
    enable_radon: bool = True
    enable_vulture: bool = True
    bandit_severity: str = "medium"
    semgrep_rules: str = "auto"
    radon_complexity_threshold: int = 10


class StaticAnalyzer(BaseAnalyzer):
    def __init__(self, config: Dict[str, Any] = None):
        super().__init__(config)
        self.analysis_config = StaticAnalysisConfig(**config.get("static_analysis", {}))

    async def analyze(self, repo_path: str, **kwargs) -> AnalysisResult:
        findings = []
        summary = {"tools_run": [], "total_issues": 0}

        if self.analysis_config.enable_bandit:
            bandit_findings = await self._run_bandit(repo_path)
            findings.extend(bandit_findings)
            summary["tools_run"].append("bandit")
            summary["bandit_issues"] = len(bandit_findings)

        if self.analysis_config.enable_semgrep:
            semgrep_findings = await self._run_semgrep(repo_path)
            findings.extend(semgrep_findings)
            summary["tools_run"].append("semgrep")
            summary["semgrep_issues"] = len(semgrep_findings)

        if self.analysis_config.enable_radon:
            radon_findings = await self._run_radon(repo_path)
            findings.extend(radon_findings)
            summary["tools_run"].append("radon")
            summary["radon_issues"] = len(radon_findings)

        if self.analysis_config.enable_vulture:
            vulture_findings = await self._run_vulture(repo_path)
            findings.extend(vulture_findings)
            summary["tools_run"].append("vulture")
            summary["vulture_issues"] = len(vulture_findings)

        summary["total_issues"] = len(findings)

        return AnalysisResult(findings=findings, summary=summary)

    def get_supported_languages(self) -> List[str]:
        return ["python", "javascript", "typescript", "go", "rust", "java", "c", "cpp"]

    async def _run_bandit(self, repo_path: str) -> List[FindingResult]:
        findings = []
        try:
            with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
                output_file = f.name

            cmd = [
                "bandit", "-r", repo_path,
                "-f", "json",
                "-o", output_file,
                "-ll" if self.analysis_config.bandit_severity == "low" else
                "-l" if self.analysis_config.bandit_severity == "medium" else "",
            ]
            cmd = [c for c in cmd if c]

            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)

            if os.path.exists(output_file):
                with open(output_file, "r") as f:
                    data = json.load(f)
                os.unlink(output_file)

                for issue in data.get("results", []):
                    findings.append(FindingResult(
                        category=FindingCategory.STATIC_ANALYSIS,
                        severity=self._map_bandit_severity(issue.get("issue_severity", "MEDIUM")),
                        title=f"Bandit: {issue.get('test_name', 'Unknown')}",
                        description=issue.get("issue_text", ""),
                        file_path=issue.get("filename", "").replace(repo_path + "/", ""),
                        line_start=issue.get("line_number"),
                        line_end=issue.get("line_number"),
                        code_snippet=issue.get("code", ""),
                        rule_id=issue.get("test_id"),
                        tool="bandit",
                        confidence=self._map_bandit_confidence(issue.get("issue_confidence", "MEDIUM")),
                        metadata={"cwe": issue.get("issue_cwe", {})},
                    ))

        except subprocess.TimeoutExpired:
            logger.warning("Bandit analysis timed out", repo_path=repo_path)
        except Exception as e:
            logger.error("Bandit analysis failed", error=str(e))

        return findings

    async def _run_semgrep(self, repo_path: str) -> List[FindingResult]:
        findings = []
        try:
            with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
                output_file = f.name

            cmd = [
                "semgrep", "scan",
                "--json", f"--output={output_file}",
                "--config", self.analysis_config.semgrep_rules,
                repo_path,
            ]

            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)

            if os.path.exists(output_file):
                with open(output_file, "r") as f:
                    data = json.load(f)
                os.unlink(output_file)

                for result_item in data.get("results", []):
                    findings.append(FindingResult(
                        category=FindingCategory.STATIC_ANALYSIS,
                        severity=self._map_semgrep_severity(result_item.get("extra", {}).get("severity", "INFO")),
                        title=f"Semgrep: {result_item.get('check_id', 'Unknown')}",
                        description=result_item.get("extra", {}).get("message", ""),
                        file_path=result_item.get("path", "").replace(repo_path + "/", ""),
                        line_start=result_item.get("start", {}).get("line"),
                        line_end=result_item.get("end", {}).get("line"),
                        code_snippet=result_item.get("extra", {}).get("lines", ""),
                        rule_id=result_item.get("check_id"),
                        tool="semgrep",
                        confidence=0.8,
                        metadata={"metadata": result_item.get("extra", {}).get("metadata", {})},
                    ))

        except subprocess.TimeoutExpired:
            logger.warning("Semgrep analysis timed out", repo_path=repo_path)
        except Exception as e:
            logger.error("Semgrep analysis failed", error=str(e))

        return findings

    async def _run_radon(self, repo_path: str) -> List[FindingResult]:
        findings = []
        try:
            cmd = ["radon", "cc", "-j", repo_path]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)

            if result.returncode == 0 and result.stdout:
                data = json.loads(result.stdout)
                for file_path, functions in data.items():
                    for func in functions:
                        complexity = func.get("complexity", 0)
                        if complexity > self.analysis_config.radon_complexity_threshold:
                            findings.append(FindingResult(
                                category=FindingCategory.STATIC_ANALYSIS,
                                severity=FindingSeverity.MEDIUM if complexity < 20 else FindingSeverity.HIGH,
                                title=f"High Cyclomatic Complexity: {func.get('name', 'Unknown')}",
                                description=f"Function has cyclomatic complexity of {complexity} (threshold: {self.analysis_config.radon_complexity_threshold})",
                                file_path=file_path.replace(repo_path + "/", ""),
                                line_start=func.get("lineno"),
                                line_end=func.get("endline"),
                                rule_id="CC001",
                                tool="radon",
                                confidence=0.9,
                                metadata={"complexity": complexity, "type": "cyclomatic"},
                            ))

        except Exception as e:
            logger.error("Radon analysis failed", error=str(e))

        return findings

    async def _run_vulture(self, repo_path: str) -> List[FindingResult]:
        findings = []
        try:
            cmd = ["vulture", repo_path, "--json"]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)

            if result.returncode in [0, 1] and result.stdout:
                data = json.loads(result.stdout)
                for item in data:
                    findings.append(FindingResult(
                        category=FindingCategory.STATIC_ANALYSIS,
                        severity=FindingSeverity.LOW,
                        title=f"Unused Code: {item.get('name', 'Unknown')}",
                        description=f"Potentially unused {item.get('typ', 'code')} detected",
                        file_path=item.get("file", "").replace(repo_path + "/", ""),
                        line_start=item.get("line"),
                        rule_id="VULTURE001",
                        tool="vulture",
                        confidence=0.6,
                        metadata={"type": item.get("typ")},
                    ))

        except Exception as e:
            logger.error("Vulture analysis failed", error=str(e))

        return findings

    def _map_bandit_severity(self, severity: str) -> FindingSeverity:
        mapping = {"LOW": FindingSeverity.LOW, "MEDIUM": FindingSeverity.MEDIUM, "HIGH": FindingSeverity.HIGH}
        return mapping.get(severity.upper(), FindingSeverity.MEDIUM)

    def _map_bandit_confidence(self, confidence: str) -> float:
        mapping = {"LOW": 0.3, "MEDIUM": 0.6, "HIGH": 0.9}
        return mapping.get(confidence.upper(), 0.5)

    def _map_semgrep_severity(self, severity: str) -> FindingSeverity:
        mapping = {"INFO": FindingSeverity.INFO, "WARNING": FindingSeverity.MEDIUM, "ERROR": FindingSeverity.HIGH}
        return mapping.get(severity.upper(), FindingSeverity.INFO)