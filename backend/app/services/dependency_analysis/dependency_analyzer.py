import json
import subprocess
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
class DependencyConfig:
    enable_safety_check: bool = True
    enable_pip_audit: bool = True
    enable_npm_audit: bool = True
    enable_license_check: bool = True
    enable_outdated_check: bool = True
    vuln_db_update_interval_hours: int = 24
    ignore_severities: List[str] = None
    allowed_licenses: List[str] = None

    def __post_init__(self):
        if self.ignore_severities is None:
            self.ignore_severities = ["low"]
        if self.allowed_licenses is None:
            self.allowed_licenses = [
                "MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause",
                "ISC", "MPL-2.0", "LGPL-2.1", "LGPL-3.0",
            ]


class DependencyAnalyzer(BaseAnalyzer):
    def __init__(self, config: Dict[str, Any] = None):
        super().__init__(config)
        self.dep_config = DependencyConfig(**config.get("dependency_analysis", {}))

    async def analyze(self, repo_path: str, **kwargs) -> AnalysisResult:
        findings = []
        summary = {"ecosystems": [], "total_dependencies": 0, "vulnerable_dependencies": 0}

        repo_path = Path(repo_path)

        python_findings = await self._analyze_python(repo_path)
        findings.extend(python_findings)
        if python_findings:
            summary["ecosystems"].append("python")

        js_findings = await self._analyze_javascript(repo_path)
        findings.extend(js_findings)
        if js_findings:
            summary["ecosystems"].append("javascript")

        summary["total_dependencies"] = len(set(
            f.metadata.get("package") for f in findings if f.metadata.get("package")
        ))
        summary["vulnerable_dependencies"] = len([
            f for f in findings if f.category == FindingCategory.DEPENDENCY and f.severity in [FindingSeverity.HIGH, FindingSeverity.CRITICAL]
        ])

        return AnalysisResult(findings=findings, summary=summary)

    def get_supported_languages(self) -> List[str]:
        return ["python", "javascript", "typescript"]

    async def _analyze_python(self, repo_path: Path) -> List[FindingResult]:
        findings = []

        req_files = list(repo_path.rglob("requirements*.txt")) + \
                   list(repo_path.rglob("Pipfile")) + \
                   list(repo_path.rglob("pyproject.toml")) + \
                   list(repo_path.rglob("setup.py"))

        if not req_files:
            return findings

        if self.dep_config.enable_safety_check:
            safety_findings = await self._run_safety(req_files[0])
            findings.extend(safety_findings)

        if self.dep_config.enable_pip_audit:
            pip_audit_findings = await self._run_pip_audit(req_files[0])
            findings.extend(pip_audit_findings)

        return findings

    async def _analyze_javascript(self, repo_path: Path) -> List[FindingResult]:
        findings = []

        package_files = list(repo_path.rglob("package.json"))
        if not package_files:
            return findings

        if self.dep_config.enable_npm_audit:
            npm_findings = await self._run_npm_audit(package_files[0])
            findings.extend(npm_findings)

        return findings

    async def _run_safety(self, req_file: Path) -> List[FindingResult]:
        findings = []
        try:
            with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
                output_file = f.name

            cmd = ["safety", "check", "-r", str(req_file), "--json", "--output", output_file]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)

            if os.path.exists(output_file):
                with open(output_file, "r") as f:
                    data = json.load(f)
                os.unlink(output_file)

                for vuln in data:
                    severity = self._map_safety_severity(vuln.get("severity", "medium"))
                    if severity.value in self.dep_config.ignore_severities:
                        continue

                    findings.append(FindingResult(
                        category=FindingCategory.DEPENDENCY,
                        severity=severity,
                        title=f"Vulnerable Dependency: {vuln.get('package_name', 'Unknown')}",
                        description=f"{vuln.get('advisory', 'Vulnerability found')} (CVE: {vuln.get('cve', 'N/A')})",
                        file_path=str(req_file.relative_to(req_file.parents[2])) if len(req_file.parents) > 2 else str(req_file),
                        rule_id=f"SAFETY-{vuln.get('cve', 'UNKNOWN')}",
                        tool="safety",
                        confidence=0.9,
                        metadata={
                            "package": vuln.get("package_name"),
                            "installed_version": vuln.get("installed_version"),
                            "vulnerable_spec": vuln.get("vulnerable_spec"),
                            "cve": vuln.get("cve"),
                            "advisory": vuln.get("advisory"),
                        },
                    ))

        except Exception as e:
            logger.error("Safety check failed", error=str(e))

        return findings

    async def _run_pip_audit(self, req_file: Path) -> List[FindingResult]:
        findings = []
        try:
            with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
                output_file = f.name

            cmd = ["pip-audit", "-r", str(req_file), "--format=json", "--output", output_file]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)

            if os.path.exists(output_file):
                with open(output_file, "r") as f:
                    data = json.load(f)
                os.unlink(output_file)

                for vuln in data.get("vulnerabilities", []):
                    severity = self._map_pip_audit_severity(vuln.get("severity", "medium"))
                    if severity.value in self.dep_config.ignore_severities:
                        continue

                    findings.append(FindingResult(
                        category=FindingCategory.DEPENDENCY,
                        severity=severity,
                        title=f"Vulnerable Dependency: {vuln.get('package', 'Unknown')}",
                        description=vuln.get("description", "Vulnerability found"),
                        file_path=str(req_file.relative_to(req_file.parents[2])) if len(req_file.parents) > 2 else str(req_file),
                        rule_id=f"PIP-AUDIT-{vuln.get('id', 'UNKNOWN')}",
                        tool="pip-audit",
                        confidence=0.9,
                        metadata={
                            "package": vuln.get("package"),
                            "installed_version": vuln.get("installed_version"),
                            "fixed_versions": vuln.get("fixed_versions", []),
                            "id": vuln.get("id"),
                        },
                    ))

        except Exception as e:
            logger.error("pip-audit check failed", error=str(e))

        return findings

    async def _run_npm_audit(self, package_file: Path) -> List[FindingResult]:
        findings = []
        try:
            repo_root = package_file.parent
            cmd = ["npm", "audit", "--json"]
            result = subprocess.run(cmd, cwd=repo_root, capture_output=True, text=True, timeout=180)

            if result.stdout:
                data = json.loads(result.stdout)

                for vuln_id, vuln in data.get("vulnerabilities", {}).items():
                    severity = self._map_npm_severity(vuln.get("severity", "moderate"))
                    if severity.value in self.dep_config.ignore_severities:
                        continue

                    findings.append(FindingResult(
                        category=FindingCategory.DEPENDENCY,
                        severity=severity,
                        title=f"Vulnerable Dependency: {vuln.get('name', 'Unknown')}",
                        description=f"{vuln.get('title', 'Vulnerability found')} (CWE: {vuln.get('cwe', 'N/A')})",
                        file_path=str(package_file.relative_to(package_file.parents[2])) if len(package_file.parents) > 2 else str(package_file),
                        rule_id=f"NPM-{vuln_id}",
                        tool="npm-audit",
                        confidence=0.85,
                        metadata={
                            "package": vuln.get("name"),
                            "version": vuln.get("version"),
                            "severity": vuln.get("severity"),
                            "cwe": vuln.get("cwe"),
                            "via": vuln.get("via", []),
                            "effects": vuln.get("effects", []),
                        },
                    ))

        except Exception as e:
            logger.error("npm audit failed", error=str(e))

        return findings

    def _map_safety_severity(self, severity: str) -> FindingSeverity:
        mapping = {"low": FindingSeverity.LOW, "medium": FindingSeverity.MEDIUM, "high": FindingSeverity.HIGH, "critical": FindingSeverity.CRITICAL}
        return mapping.get(severity.lower(), FindingSeverity.MEDIUM)

    def _map_pip_audit_severity(self, severity: str) -> FindingSeverity:
        mapping = {"low": FindingSeverity.LOW, "medium": FindingSeverity.MEDIUM, "high": FindingSeverity.HIGH, "critical": FindingSeverity.CRITICAL}
        return mapping.get(severity.lower(), FindingSeverity.MEDIUM)

    def _map_npm_severity(self, severity: str) -> FindingSeverity:
        mapping = {
            "low": FindingSeverity.LOW,
            "moderate": FindingSeverity.MEDIUM,
            "high": FindingSeverity.HIGH,
            "critical": FindingSeverity.CRITICAL,
            "info": FindingSeverity.INFO,
        }
        return mapping.get(severity.lower(), FindingSeverity.MEDIUM)