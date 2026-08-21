import re
import yaml
from pathlib import Path
from typing import List, Dict, Any, Optional
from dataclasses import dataclass, field

from app.services.base import BaseAnalyzer, FindingResult, AnalysisResult
from app.schemas import FindingCategory, FindingSeverity
from app.utils.logging import get_logger

logger = get_logger(__name__)


@dataclass
class PatternRule:
    id: str
    name: str
    description: str
    pattern: str
    category: str
    severity: str
    languages: List[str] = field(default_factory=list)
    file_patterns: List[str] = field(default_factory=list)
    confidence: float = 0.8
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class PatternConfig:
    rules_file: str = "data/suspicious_patterns.yaml"
    custom_rules: List[Dict[str, Any]] = field(default_factory=list)
    enable_builtin_rules: bool = True


class PatternDetector(BaseAnalyzer):
    BUILTIN_RULES = [
        PatternRule(
            id="SUSP-001",
            name="Cryptocurrency Miner",
            description="Code patterns associated with cryptocurrency mining",
            pattern=r"(stratum\+tcp|xmrig|minergate|coinhive|cryptonight|monero|bitcoin|ethereum)\s*(?:pool|worker|address)",
            category="malware",
            severity="high",
            languages=["javascript", "typescript", "python", "go", "rust"],
            confidence=0.9,
        ),
        PatternRule(
            id="SUSP-002",
            name="Reverse Shell",
            description="Patterns indicating reverse shell implementation",
            pattern=r"(bash|sh)\s+-i\s*>&\s*/dev/tcp/|/bin/bash\s+-i\s*>&\s*/dev/tcp|nc\s+-e\s+/bin/bash|socat\s+tcp:",
            category="malware",
            severity="critical",
            languages=["shell", "python", "php"],
            confidence=0.95,
        ),
        PatternRule(
            id="SUSP-003",
            name="Credential Theft",
            description="Patterns for stealing credentials or tokens",
            pattern=r"(?:password|passwd|secret|token|api_key|access_key)\s*[:=]\s*[\"'][^\"']{8,}[\"']",
            category="credential_theft",
            severity="high",
            languages=["all"],
            confidence=0.7,
        ),
        PatternRule(
            id="SUSP-004",
            name="Data Exfiltration",
            description="Patterns suggesting data exfiltration",
            pattern=r"(?:exfil|steal|upload|send|post)\s*(?:data|file|info|cred|token|key)",
            category="data_exfiltration",
            severity="high",
            languages=["all"],
            confidence=0.6,
        ),
        PatternRule(
            id="SUSP-005",
            name="Persistence Mechanism",
            description="Patterns for establishing persistence",
            pattern=r"(?:crontab|systemd|service|rc\.local|bashrc|profile|registry)\s*(?:add|install|enable|create)",
            category="persistence",
            severity="medium",
            languages=["shell", "python"],
            confidence=0.7,
        ),
        PatternRule(
            id="SUSP-006",
            name="Process Injection",
            description="Patterns for process injection or hollowing",
            pattern=r"(?:CreateRemoteThread|WriteProcessMemory|VirtualAllocEx|OpenProcess|ptrace|inject)",
            category="process_injection",
            severity="critical",
            languages=["c", "cpp", "csharp", "go", "rust"],
            confidence=0.85,
        ),
        PatternRule(
            id="SUSP-007",
            name="Anti-Analysis",
            description="Anti-debugging or anti-VM techniques",
            pattern=r"(?:IsDebuggerPresent|CheckRemoteDebuggerPresent|vmware|virtualbox|vbox|qemu|xen|hyperv)",
            category="anti_analysis",
            severity="medium",
            languages=["c", "cpp", "csharp", "go", "rust", "python"],
            confidence=0.75,
        ),
        PatternRule(
            id="SUSP-008",
            name="Suspicious File Operations",
            description="Unusual file operations that may indicate malicious activity",
            pattern=r"(?:os\.remove|shutil\.rmtree|os\.unlink|File\.delete|Files\.delete)\s*\([^)]*(?:\*|\.\.|/etc|/var|/root|C:\\\\Windows|C:\\\\Program Files)",
            category="file_manipulation",
            severity="high",
            languages=["python", "java", "csharp"],
            confidence=0.7,
        ),
        PatternRule(
            id="SUSP-009",
            name="Command Execution",
            description="Direct command execution patterns",
            pattern=r"(?:subprocess|exec|system|popen|shell_exec|passthru|proc_open)\s*\([^)]*(?:rm\s+-rf|dd\s+if=|mkfs|format\s+|:\(\)\{)",
            category="command_execution",
            severity="critical",
            languages=["python", "php", "shell", "go", "rust"],
            confidence=0.9,
        ),
        PatternRule(
            id="SUSP-010",
            name="Network Scanning",
            description="Patterns indicating network reconnaissance",
            pattern=r"(?:nmap|masscan|zmap|port\s*scan|socket\s*connect|connect_ex)\s*\([^)]*(?:range|subnet|/24|/16)",
            category="reconnaissance",
            severity="medium",
            languages=["python", "go", "rust", "c"],
            confidence=0.8,
        ),
    ]

    def __init__(self, config: Dict[str, Any] = None):
        super().__init__(config)
        self.pattern_config = PatternConfig(**config.get("suspicious_patterns", {}))
        self.rules = self._load_rules()

    def _load_rules(self) -> List[PatternRule]:
        rules = []

        if self.pattern_config.enable_builtin_rules:
            rules.extend(self.BUILTIN_RULES)

        for custom in self.pattern_config.custom_rules:
            rules.append(PatternRule(**custom))

        try:
            with open(self.pattern_config.rules_file, "r") as f:
                data = yaml.safe_load(f)
                if data and "rules" in data:
                    for rule_data in data["rules"]:
                        rules.append(PatternRule(**rule_data))
        except FileNotFoundError:
            logger.warning("Custom patterns file not found", path=self.pattern_config.rules_file)

        return rules

    async def analyze(self, repo_path: str, **kwargs) -> AnalysisResult:
        findings = []
        summary = {"rules_checked": len(self.rules), "files_analyzed": 0, "matches_found": 0}

        repo_path = Path(repo_path)
        for file_path in repo_path.rglob("*"):
            if file_path.is_file() and self._should_analyze(file_path):
                summary["files_analyzed"] += 1
                file_findings = await self._analyze_file(file_path, repo_path)
                findings.extend(file_findings)
                summary["matches_found"] += len(file_findings)

        return AnalysisResult(findings=findings, summary=summary)

    def get_supported_languages(self) -> List[str]:
        return ["all"]

    def _should_analyze(self, file_path: Path) -> bool:
        if file_path.stat().st_size > 1024 * 1024:
            return False
        text_extensions = {
            ".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".rs", ".java",
            ".cpp", ".c", ".h", ".cs", ".php", ".rb", ".sh", ".bash",
            ".ps1", ".sql", ".html", ".htm", ".xml", ".json", ".yaml",
            ".yml", ".toml", ".ini", ".cfg", ".conf", ".md", ".txt",
        }
        return file_path.suffix in text_extensions

    async def _analyze_file(self, file_path: Path, repo_path: Path) -> List[FindingResult]:
        findings = []
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
            rel_path = str(file_path.relative_to(repo_path))
            language = self._detect_language(file_path)

            for rule in self.rules:
                if rule.languages and "all" not in rule.languages and language not in rule.languages:
                    continue

                if rule.file_patterns:
                    matched = False
                    for pattern in rule.file_patterns:
                        if file_path.match(pattern):
                            matched = True
                            break
                    if not matched:
                        continue

                matches = list(re.finditer(rule.pattern, content, re.IGNORECASE | re.MULTILINE))
                for match in matches:
                    line_num = content[:match.start()].count("\n") + 1
                    context_start = max(0, match.start() - 100)
                    context_end = min(len(content), match.end() + 100)
                    context = content[context_start:context_end]

                    severity = self._map_severity(rule.severity)

                    findings.append(FindingResult(
                        category=FindingCategory.SUSPICIOUS_PATTERN,
                        severity=severity,
                        title=f"Suspicious Pattern: {rule.name}",
                        description=rule.description,
                        file_path=rel_path,
                        line_start=line_num,
                        line_end=line_num,
                        code_snippet=context,
                        rule_id=rule.id,
                        tool="pattern_detector",
                        confidence=rule.confidence,
                        metadata={
                            "pattern_category": rule.category,
                            "matched_text": match.group()[:200],
                        },
                    ))

        except Exception as e:
            logger.warning("Failed to analyze file for patterns", file=str(file_path), error=str(e))

        return findings

    def _detect_language(self, file_path: Path) -> str:
        ext_map = {
            ".py": "python", ".js": "javascript", ".jsx": "javascript",
            ".ts": "typescript", ".tsx": "typescript", ".go": "go",
            ".rs": "rust", ".java": "java", ".cpp": "cpp", ".c": "c",
            ".cs": "csharp", ".php": "php", ".rb": "ruby", ".sh": "shell",
            ".bash": "shell", ".ps1": "powershell",
        }
        return ext_map.get(file_path.suffix, "unknown")

    def _map_severity(self, severity: str) -> FindingSeverity:
        mapping = {
            "info": FindingSeverity.INFO,
            "low": FindingSeverity.LOW,
            "medium": FindingSeverity.MEDIUM,
            "high": FindingSeverity.HIGH,
            "critical": FindingSeverity.CRITICAL,
        }
        return mapping.get(severity.lower(), FindingSeverity.MEDIUM)