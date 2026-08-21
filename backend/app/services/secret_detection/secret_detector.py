import re
import math
import os
from pathlib import Path
from typing import List, Dict, Any, Optional, Set, Tuple
from dataclasses import dataclass
from enum import Enum

from app.services.base import BaseAnalyzer, FindingResult, AnalysisResult
from app.schemas import FindingCategory, FindingSeverity
from app.utils.logging import get_logger

logger = get_logger(__name__)


class SecretType(Enum):
    AWS_ACCESS_KEY = "AWS_ACCESS_KEY"
    AWS_SECRET_KEY = "AWS_SECRET_KEY"
    GITHUB_TOKEN = "GITHUB_TOKEN"
    GITHUB_PAT = "GITHUB_PAT"
    DATABASE_URL = "DATABASE_URL"
    PRIVATE_KEY = "PRIVATE_KEY"
    SSH_PRIVATE_KEY = "SSH_PRIVATE_KEY"
    API_KEY = "API_KEY"
    SECRET_KEY = "SECRET_KEY"
    ACCESS_TOKEN = "ACCESS_TOKEN"
    OAUTH_TOKEN = "OAUTH_TOKEN"
    JWT_TOKEN = "JWT_TOKEN"
    SLACK_TOKEN = "SLACK_TOKEN"
    DISCORD_TOKEN = "DISCORD_TOKEN"
    TELEGRAM_TOKEN = "TELEGRAM_TOKEN"
    HEROKU_API_KEY = "HEROKU_API_KEY"
    NPM_TOKEN = "NPM_TOKEN"
    PYPI_TOKEN = "PYPI_TOKEN"
    DOCKER_HUB_TOKEN = "DOCKER_HUB_TOKEN"
    GENERIC_API_KEY = "GENERIC_API_KEY"
    GENERIC_SECRET = "GENERIC_SECRET"
    PASSWORD = "PASSWORD"
    JWT = "JWT"
    CONNECTION_STRING = "CONNECTION_STRING"
    CLOUD_CREDENTIAL = "CLOUD_CREDENTIAL"


@dataclass
class SecretPattern:
    name: str
    secret_type: SecretType
    pattern: re.Pattern
    severity: FindingSeverity
    keywords: List[str]
    min_entropy: float = 0.0
    redact_template: str = "[REDACTED]"
    description: str = ""
    confidence_base: float = 0.8
    file_extensions: Optional[List[str]] = None


class SecretDetector(BaseAnalyzer):
    PLACEHOLDER_PATTERNS = [
        r"^YOUR_API_KEY$",
        r"^YOUR_SECRET_KEY$",
        r"^YOUR_PASSWORD$",
        r"^YOUR_TOKEN$",
        r"^YOUR_KEY$",
        r"^EXAMPLE_API_KEY$",
        r"^EXAMPLE_SECRET$",
        r"^EXAMPLE_PASSWORD$",
        r"^EXAMPLE_TOKEN$",
        r"^PLACEHOLDER$",
        r"^DUMMY$",
        r"^TEST_API_KEY$",
        r"^TEST_SECRET$",
        r"^TEST_PASSWORD$",
        r"^TEST_TOKEN$",
        r"^FAKE_API_KEY$",
        r"^FAKE_SECRET$",
        r"^FAKE_PASSWORD$",
        r"^FAKE_TOKEN$",
        r"^INSERT_KEY_HERE$",
        r"^INSERT_SECRET_HERE$",
        r"^INSERT_TOKEN_HERE$",
        r"^CHANGE_ME$",
        r"^REPLACE_ME$",
        r"^TODO$",
        r"^FIXME$",
        r"^XXX$",
        r"^your-api-key$",
        r"^your-secret$",
        r"^your-password$",
        r"^your-token$",
        r"^example\.com$",
        r"^localhost$",
        r"^127\.0\.0\.1$",
        r"^0\.0\.0\.0$",
    ]

    def __init__(self, config: Dict[str, Any] = None):
        super().__init__(config)
        self.config = config or {}
        self.entropy_threshold = self.config.get("entropy_threshold", 4.5)
        self.min_secret_length = self.config.get("min_secret_length", 16)
        self.max_findings_per_file = self.config.get("max_findings_per_file", 50)
        self.patterns = self._load_patterns()
        self.placeholder_regex = re.compile("|".join(self.PLACEHOLDER_PATTERNS), re.IGNORECASE)

    def _load_patterns(self) -> List[SecretPattern]:
        return [
            SecretPattern(
                name="AWS Access Key ID",
                secret_type=SecretType.AWS_ACCESS_KEY,
                pattern=re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
                severity=FindingSeverity.CRITICAL,
                keywords=["aws", "access", "key", "id"],
                description="AWS Access Key ID detected",
                confidence_base=0.95,
            ),
            SecretPattern(
                name="AWS Secret Access Key",
                secret_type=SecretType.AWS_SECRET_KEY,
                pattern=re.compile(r"\b([A-Za-z0-9/+=]{40})\b"),
                severity=FindingSeverity.CRITICAL,
                keywords=["aws", "secret", "access", "key"],
                min_entropy=4.0,
                description="AWS Secret Access Key detected",
                confidence_base=0.9,
            ),
            SecretPattern(
                name="GitHub Personal Access Token",
                secret_type=SecretType.GITHUB_PAT,
                pattern=re.compile(r"(?<![A-Za-z0-9_])(ghp_[A-Za-z0-9]{32,})(?![A-Za-z0-9_])"),
                severity=FindingSeverity.CRITICAL,
                keywords=["github", "token", "pat"],
                description="GitHub Personal Access Token detected",
                confidence_base=0.98,
            ),
            SecretPattern(
                name="GitHub OAuth Token",
                secret_type=SecretType.GITHUB_TOKEN,
                pattern=re.compile(r"(?<![A-Za-z0-9_])(gho_[A-Za-z0-9]{32,})(?![A-Za-z0-9_])"),
                severity=FindingSeverity.CRITICAL,
                keywords=["github", "oauth", "token"],
                description="GitHub OAuth Token detected",
                confidence_base=0.98,
            ),
            SecretPattern(
                name="GitHub App Token",
                secret_type=SecretType.GITHUB_TOKEN,
                pattern=re.compile(r"(?<![A-Za-z0-9_])(ghs_[A-Za-z0-9]{32,})(?![A-Za-z0-9_])"),
                severity=FindingSeverity.CRITICAL,
                keywords=["github", "app", "token"],
                description="GitHub App Token detected",
                confidence_base=0.98,
            ),
            SecretPattern(
                name="GitHub Refresh Token",
                secret_type=SecretType.GITHUB_TOKEN,
                pattern=re.compile(r"(?<![A-Za-z0-9_])(ghr_[A-Za-z0-9]{32,})(?![A-Za-z0-9_])"),
                severity=FindingSeverity.CRITICAL,
                keywords=["github", "refresh", "token"],
                description="GitHub Refresh Token detected",
                confidence_base=0.98,
            ),
            SecretPattern(
                name="Generic API Key",
                secret_type=SecretType.GENERIC_API_KEY,
                pattern=re.compile(r"(?i)(api[_\-]?key|apikey)\s*[=:]\s*[\"']?([A-Za-z0-9_\-]{20,})[\"']?"),
                severity=FindingSeverity.HIGH,
                keywords=["api", "key"],
                description="Generic API key assignment detected",
                confidence_base=0.75,
            ),
            SecretPattern(
                name="Generic Secret",
                secret_type=SecretType.GENERIC_SECRET,
                pattern=re.compile(r"(?i)(secret[_\-]?key|secretkey|secret)\s*[=:]\s*[\"']?([A-Za-z0-9_\-]{20,})[\"']?"),
                severity=FindingSeverity.HIGH,
                keywords=["secret", "key"],
                description="Generic secret assignment detected",
                confidence_base=0.75,
            ),
            SecretPattern(
                name="Password Assignment",
                secret_type=SecretType.PASSWORD,
                pattern=re.compile(r"(?i)(password|passwd|pwd)\s*[=:]\s*[\"']([^\"']{8,})[\"']"),
                severity=FindingSeverity.HIGH,
                keywords=["password", "passwd", "pwd"],
                description="Hardcoded password detected",
                confidence_base=0.8,
            ),
            SecretPattern(
                name="JWT Token",
                secret_type=SecretType.JWT,
                pattern=re.compile(r"\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"),
                severity=FindingSeverity.CRITICAL,
                keywords=["jwt", "token", "bearer"],
                description="JWT token detected",
                confidence_base=0.95,
            ),
            SecretPattern(
                name="Database Connection String",
                secret_type=SecretType.CONNECTION_STRING,
                pattern=re.compile(
                    r"(?i)(mongodb|postgres|postgresql|mysql|redis)://[^:\s]+:[^@\s]+@[^/\s]+"
                ),
                severity=FindingSeverity.CRITICAL,
                keywords=["database", "connection", "uri", "mongodb", "postgres", "mysql", "redis"],
                description="Database connection string with credentials detected",
                confidence_base=0.95,
            ),
            SecretPattern(
                name="Private Key (PEM)",
                secret_type=SecretType.PRIVATE_KEY,
                pattern=re.compile(
                    r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
                    re.MULTILINE | re.DOTALL
                ),
                severity=FindingSeverity.CRITICAL,
                keywords=["private", "key", "pem", "rsa", "ec", "dsa"],
                description="Private key in PEM format detected",
                confidence_base=0.99,
            ),
            SecretPattern(
                name="SSH Private Key (OpenSSH)",
                secret_type=SecretType.SSH_PRIVATE_KEY,
                pattern=re.compile(
                    r"-----BEGIN OPENSSH PRIVATE KEY-----[\s\S]*?-----END OPENSSH PRIVATE KEY-----"
                ),
                severity=FindingSeverity.CRITICAL,
                keywords=["ssh", "private", "key", "openssh"],
                description="OpenSSH private key detected",
                confidence_base=0.99,
            ),
            SecretPattern(
                name="Slack Token",
                secret_type=SecretType.SLACK_TOKEN,
                pattern=re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b"),
                severity=FindingSeverity.HIGH,
                keywords=["slack", "token", "xoxb", "xoxp", "xoxa", "xoxr", "xoxs"],
                description="Slack token detected",
                confidence_base=0.95,
            ),
            SecretPattern(
                name="Discord Token",
                secret_type=SecretType.DISCORD_TOKEN,
                pattern=re.compile(r"[A-Za-z0-9_-]{24}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}"),
                severity=FindingSeverity.HIGH,
                keywords=["discord", "token", "bot"],
                description="Discord bot token detected",
                confidence_base=0.9,
            ),
            SecretPattern(
                name="Telegram Bot Token",
                secret_type=SecretType.TELEGRAM_TOKEN,
                pattern=re.compile(r"\d{8,10}:[A-Za-z0-9_-]{32,}"),
                severity=FindingSeverity.HIGH,
                keywords=["telegram", "bot", "token"],
                description="Telegram bot token detected",
                confidence_base=0.95,
            ),
            SecretPattern(
                name="Heroku API Key",
                secret_type=SecretType.HEROKU_API_KEY,
                pattern=re.compile(r"\b([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})\b"),
                severity=FindingSeverity.HIGH,
                keywords=["heroku", "api", "key"],
                description="Heroku API key detected",
                confidence_base=0.8,
            ),
            SecretPattern(
                name="NPM Token",
                secret_type=SecretType.NPM_TOKEN,
                pattern=re.compile(r"(?<![A-Za-z0-9_])(npm_[A-Za-z0-9]{32,})(?![A-Za-z0-9_])"),
                severity=FindingSeverity.HIGH,
                keywords=["npm", "token"],
                description="NPM token detected",
                confidence_base=0.95,
            ),
            SecretPattern(
                name="PyPI Token",
                secret_type=SecretType.PYPI_TOKEN,
                pattern=re.compile(r"\b(pypi-[A-Za-z0-9]{20,})\b"),
                severity=FindingSeverity.HIGH,
                keywords=["pypi", "token"],
                description="PyPI token detected",
                confidence_base=0.95,
            ),
            SecretPattern(
                name="Docker Hub Token",
                secret_type=SecretType.DOCKER_HUB_TOKEN,
                pattern=re.compile(r"\b(dckr_pat_[A-Za-z0-9]{32,})\b"),
                severity=FindingSeverity.HIGH,
                keywords=["docker", "hub", "token", "pat"],
                description="Docker Hub personal access token detected",
                confidence_base=0.95,
            ),
            SecretPattern(
                name="Generic High Entropy String",
                secret_type=SecretType.GENERIC_SECRET,
                pattern=re.compile(r"[A-Za-z0-9/+=]{32,}"),
                severity=FindingSeverity.MEDIUM,
                keywords=[],
                min_entropy=4.5,
                description="High entropy string potentially containing a secret",
                confidence_base=0.5,
            ),
        ]

    async def analyze(self, repo_path: str, **kwargs) -> AnalysisResult:
        findings = []
        summary = {
            "files_scanned": 0,
            "patterns_checked": len(self.patterns),
            "total_secrets": 0,
            "by_severity": {},
            "by_type": {},
        }

        repo_path = Path(repo_path)
        for file_path in repo_path.rglob("*"):
            if not file_path.is_file():
                continue
            if not self._should_analyze(file_path):
                continue

            summary["files_scanned"] += 1
            file_findings = await self._analyze_file(file_path, repo_path)
            findings.extend(file_findings)

            if len(findings) > self.max_findings_per_file * summary["files_scanned"]:
                break

        for finding in findings:
            sev = finding.severity.value
            summary["by_severity"][sev] = summary["by_severity"].get(sev, 0) + 1
            rule_id = finding.rule_id or "UNKNOWN"
            summary["by_type"][rule_id] = summary["by_type"].get(rule_id, 0) + 1

        summary["total_secrets"] = len(findings)
        return AnalysisResult(findings=findings, summary=summary)

    def get_supported_languages(self) -> List[str]:
        return ["all"]

    def _should_analyze(self, file_path: Path) -> bool:
        if file_path.stat().st_size > 1024 * 1024:
            return False

        exclude_extensions = {
            ".lock", ".log", ".min.js", ".min.css", ".map",
            ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
            ".woff", ".woff2", ".ttf", ".eot", ".pdf",
            ".zip", ".tar", ".gz", ".exe", ".dll", ".so",
            ".pyc", ".pyo", ".class", ".jar", ".war",
        }

        if file_path.suffix in exclude_extensions:
            return False

        for pattern in self.config.get("exclude_patterns", []):
            if file_path.match(pattern):
                return False

        return True

    async def _analyze_file(self, file_path: Path, repo_path: Path) -> List[FindingResult]:
        findings = []
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
            if not content.strip():
                return findings

            rel_path = str(file_path.relative_to(repo_path))
            lines = content.split("\n")

            for pattern in self.patterns:
                if pattern.file_extensions and file_path.suffix not in pattern.file_extensions:
                    continue

                if len(findings) >= self.max_findings_per_file:
                    break

                file_findings = self._match_pattern(pattern, content, lines, rel_path)
                findings.extend(file_findings)

        except Exception as e:
            logger.warning("Failed to analyze file for secrets", file=str(file_path), error=str(e))

        return findings

    def _match_pattern(
        self, pattern: SecretPattern, content: str, lines: List[str], rel_path: str
    ) -> List[FindingResult]:
        findings = []

        for match in pattern.pattern.finditer(content):
            line_num = content[:match.start()].count("\n") + 1
            if line_num > len(lines):
                line_num = len(lines)

            matched_text = match.group(0)

            if self._is_placeholder(matched_text):
                continue

            secret_value = self._extract_secret_value(match, pattern)
            if secret_value and len(secret_value) < self.min_secret_length:
                continue

            if pattern.min_entropy > 0 and secret_value:
                entropy = self._calculate_entropy(secret_value)
                if entropy < pattern.min_entropy:
                    continue

            if secret_value:
                entropy = self._calculate_entropy(secret_value) if secret_value else 0
                confidence = self._calculate_confidence(pattern, secret_value, entropy)
            else:
                confidence = pattern.confidence_base * 0.8

            redacted_snippet = self._redact_snippet(match, lines, line_num, pattern)
            masked_match = self._mask_secret(matched_text, secret_value)

            finding = FindingResult(
                category=FindingCategory.SECRET,
                severity=pattern.severity,
                title=f"Secret Detected: {pattern.name}",
                description=pattern.description or f"Potential {pattern.secret_type.value} found in code",
                file_path=rel_path,
                line_start=line_num,
                line_end=line_num,
                code_snippet=redacted_snippet,
                rule_id=f"SECRET-{pattern.secret_type.value}",
                tool="secret_detector",
                confidence=confidence,
                metadata={
                    "secret_type": pattern.secret_type.value,
                    "matched_pattern": pattern.name,
                    "masked_value": masked_match,
                    "entropy": round(self._calculate_entropy(secret_value), 2) if secret_value else 0,
                },
            )
            findings.append(finding)

        return findings

    def _extract_secret_value(self, match: re.Match, pattern: SecretPattern) -> Optional[str]:
        # For patterns where the full match is the secret, use group 0
        # For patterns with capture groups, prefer group 2 (the value), then group 1
        if match.lastindex and match.lastindex >= 2:
            group2 = match.group(2)
            # Check if group 2 is just a protocol/prefix
            if group2 and len(group2.strip()) <= 20 and group2.strip().lower() in [
                "postgresql", "postgres", "mysql", "mongodb", "redis", 
                "rsa", "ec", "dsa", "openssh", "private", "key",
                "rsa ", "ec ", "dsa ", "openssh "
            ]:
                return match.group(0)
            return group2
        elif match.lastindex and match.lastindex >= 1:
            # Check if group 1 is just a protocol/prefix (like "postgresql")
            group1 = match.group(1)
            if group1 and len(group1) <= 20 and group1.lower() in [
                "postgresql", "postgres", "mysql", "mongodb", "redis", 
                "rsa", "ec", "dsa", "openssh", "private", "key",
                "rsa ", "ec ", "dsa ", "openssh "
            ]:
                return match.group(0)
            return group1
        return match.group(0)

    def _is_placeholder(self, text: str) -> bool:
        return bool(self.placeholder_regex.search(text))

    def _calculate_entropy(self, text: str) -> float:
        if not text:
            return 0.0

        char_counts = {}
        for char in text:
            char_counts[char] = char_counts.get(char, 0) + 1

        entropy = 0.0
        text_len = len(text)
        for count in char_counts.values():
            probability = count / text_len
            entropy -= probability * math.log2(probability)

        return entropy

    def _calculate_confidence(
        self, pattern: SecretPattern, secret_value: Optional[str], entropy: float
    ) -> float:
        confidence = pattern.confidence_base

        if pattern.min_entropy > 0 and secret_value:
            if entropy >= pattern.min_entropy:
                confidence = min(confidence + 0.1, 1.0)
            else:
                confidence *= 0.5

        if secret_value and len(secret_value) >= 40:
            confidence = min(confidence + 0.05, 1.0)

        return min(confidence, 1.0)

    def _redact_snippet(
        self, match: re.Match, lines: List[str], line_num: int, pattern: SecretPattern
    ) -> str:
        snippet_start = max(0, line_num - 3)
        snippet_end = min(len(lines), line_num + 2)
        snippet_lines = lines[snippet_start:snippet_end]

        matched_text = match.group(0)
        secret_value = self._extract_secret_value(match, pattern)

        redacted_lines = []
        for i, line in enumerate(snippet_lines):
            actual_line_num = snippet_start + i + 1
            if actual_line_num == line_num and secret_value:
                line = line.replace(secret_value, pattern.redact_template)
                line = line.replace(matched_text, self._mask_secret(matched_text, secret_value))
            redacted_lines.append(line)

        return "\n".join(redacted_lines)

    def _mask_secret(self, matched_text: str, secret_value: Optional[str]) -> str:
        if not secret_value:
            if len(matched_text) > 8:
                return matched_text[:4] + "[REDACTED]" + matched_text[-4:]
            return "[REDACTED]"

        if len(secret_value) <= 8:
            return "[REDACTED]"

        return secret_value[:4] + "[REDACTED]" + secret_value[-4:]

    def _calculate_shannon_entropy(self, data: str) -> float:
        return self._calculate_entropy(data)


class EntropyAnalyzer:
    @staticmethod
    def calculate_entropy(text: str) -> float:
        if not text:
            return 0.0

        char_counts = {}
        for char in text:
            char_counts[char] = char_counts.get(char, 0) + 1

        entropy = 0.0
        text_len = len(text)
        for count in char_counts.values():
            probability = count / text_len
            entropy -= probability * math.log2(probability)

        return entropy

    @staticmethod
    def is_high_entropy(text: str, threshold: float = 4.5) -> bool:
        return EntropyAnalyzer.calculate_entropy(text) >= threshold

    @staticmethod
    def find_high_entropy_strings(text: str, min_length: int = 20, threshold: float = 4.5) -> List[Tuple[str, int, float]]:
        results = []
        pattern = re.compile(rf"[A-Za-z0-9/+=]{{{min_length},}}")

        for match in pattern.finditer(text):
            candidate = match.group(0)
            entropy = EntropyAnalyzer.calculate_entropy(candidate)
            if entropy >= threshold:
                line_num = text[:match.start()].count("\n") + 1
                results.append((candidate, line_num, entropy))

        return results