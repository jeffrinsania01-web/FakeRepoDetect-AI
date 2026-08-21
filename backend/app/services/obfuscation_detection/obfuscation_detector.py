import math
import re
import base64
from pathlib import Path
from typing import List, Dict, Any, Tuple
from dataclasses import dataclass

from app.services.base import BaseAnalyzer, FindingResult, AnalysisResult
from app.schemas import FindingCategory, FindingSeverity
from app.utils.logging import get_logger

logger = get_logger(__name__)


@dataclass
class ObfuscationConfig:
    min_entropy_threshold: float = 7.5
    max_line_length_threshold: int = 500
    min_string_length: int = 50
    enable_base64_detection: bool = True
    enable_hex_detection: bool = True
    enable_eval_detection: bool = True
    enable_string_concat_detection: bool = True
    suspicious_functions: List[str] = None

    def __post_init__(self):
        if self.suspicious_functions is None:
            self.suspicious_functions = [
                "eval", "exec", "Function", "setTimeout", "setInterval",
                "atob", "btoa", "decodeURIComponent", "escape", "unescape",
                "fromCharCode", "charCodeAt", "String.fromCharCode",
            ]


class ObfuscationDetector(BaseAnalyzer):
    def __init__(self, config: Dict[str, Any] = None):
        config = config or {}
        super().__init__(config)
        self.obfuscation_config = ObfuscationConfig(**config.get("obfuscation_detection", {}))

    async def analyze(self, repo_path: str, **kwargs) -> AnalysisResult:
        findings = []
        summary = {"files_analyzed": 0, "suspicious_files": 0, "total_findings": 0}

        repo_path = Path(repo_path)
        for file_path in repo_path.rglob("*"):
            if file_path.is_file() and self._should_analyze(file_path):
                summary["files_analyzed"] += 1
                file_findings = await self._analyze_file(file_path, repo_path)
                if file_findings:
                    summary["suspicious_files"] += 1
                    findings.extend(file_findings)

        summary["total_findings"] = len(findings)

        return AnalysisResult(findings=findings, summary=summary)

    def get_supported_languages(self) -> List[str]:
        return ["javascript", "typescript", "python", "php", "ruby", "perl", "shell"]

    def _should_analyze(self, file_path: Path) -> bool:
        if file_path.stat().st_size > 1024 * 1024:
            return False
        extensions = {".js", ".ts", ".jsx", ".tsx", ".py", ".php", ".rb", ".pl", ".sh", ".bash", ".zsh"}
        return file_path.suffix in extensions

    async def _analyze_file(self, file_path: Path, repo_path: Path) -> List[FindingResult]:
        findings = []
        try:
            # Use latin-1 to preserve all byte values (0-255) for accurate entropy calculation
            content = file_path.read_text(encoding="latin-1", errors="ignore")
            rel_path = str(file_path.relative_to(repo_path))

            entropy_findings = self._check_entropy(content, rel_path)
            findings.extend(entropy_findings)

            base64_findings = self._check_base64(content, rel_path)
            findings.extend(base64_findings)

            hex_findings = self._check_hex_encoding(content, rel_path)
            findings.extend(hex_findings)

            eval_findings = self._check_eval_usage(content, rel_path)
            findings.extend(eval_findings)

            concat_findings = self._check_string_concatenation(content, rel_path)
            findings.extend(concat_findings)

            long_line_findings = self._check_long_lines(content, rel_path)
            findings.extend(long_line_findings)

        except Exception as e:
            logger.warning("Failed to analyze file for obfuscation", file=str(file_path), error=str(e))

        return findings

    def _check_entropy(self, content: str, file_path: str) -> List[FindingResult]:
        findings = []
        lines = content.split("\n")

        for i, line in enumerate(lines, 1):
            if len(line) < self.obfuscation_config.min_string_length:
                continue

            entropy = self._calculate_entropy(line)
            if entropy >= self.obfuscation_config.min_entropy_threshold:
                findings.append(FindingResult(
                    category=FindingCategory.OBFUSCATION,
                    severity=FindingSeverity.HIGH if entropy > 7.8 else FindingSeverity.MEDIUM,
                    title="High Entropy String Detected",
                    description=f"Line has unusually high entropy ({entropy:.2f}), possible obfuscation or encoded data",
                    file_path=file_path,
                    line_start=i,
                    line_end=i,
                    code_snippet=line[:200],
                    rule_id="OBF-ENTROPY",
                    tool="obfuscation_detector",
                    confidence=min(entropy / 8.0, 1.0),
                    metadata={"entropy": entropy, "line_length": len(line)},
                ))

        return findings

    def _calculate_entropy(self, text: str) -> float:
        if not text:
            return 0.0

        freq = {}
        for char in text:
            freq[char] = freq.get(char, 0) + 1

        entropy = 0.0
        length = len(text)
        for count in freq.values():
            p = count / length
            entropy -= p * math.log2(p)

        return entropy

    def _check_base64(self, content: str, file_path: str) -> List[FindingResult]:
        findings = []
        if not self.obfuscation_config.enable_base64_detection:
            return findings

        base64_pattern = re.compile(r'(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?')
        matches = base64_pattern.finditer(content)

        for match in matches:
            encoded = match.group()
            if len(encoded) < self.obfuscation_config.min_string_length:
                continue

            try:
                decoded = base64.b64decode(encoded, validate=True)
                if len(decoded) > 20:
                    line_num = content[:match.start()].count("\n") + 1
                    findings.append(FindingResult(
                        category=FindingCategory.OBFUSCATION,
                        severity=FindingSeverity.MEDIUM,
                        title="Base64 Encoded Data Detected",
                        description=f"Potential base64 encoded payload ({len(decoded)} bytes decoded)",
                        file_path=file_path,
                        line_start=line_num,
                        line_end=line_num,
                        code_snippet=encoded[:200],
                        rule_id="OBF-BASE64",
                        tool="obfuscation_detector",
                        confidence=0.7,
                        metadata={"decoded_length": len(decoded), "encoded_length": len(encoded)},
                    ))
            except Exception:
                continue

        return findings

    def _check_hex_encoding(self, content: str, file_path: str) -> List[FindingResult]:
        findings = []
        if not self.obfuscation_config.enable_hex_detection:
            return findings

        hex_pattern = re.compile(r'(?:\\x[0-9a-fA-F]{2}){10,}')
        matches = hex_pattern.finditer(content)

        for match in matches:
            line_num = content[:match.start()].count("\n") + 1
            findings.append(FindingResult(
                category=FindingCategory.OBFUSCATION,
                severity=FindingSeverity.MEDIUM,
                title="Hex Encoded String Detected",
                description="Multiple hex escape sequences found, possible obfuscation",
                file_path=file_path,
                line_start=line_num,
                line_end=line_num,
                code_snippet=match.group()[:200],
                rule_id="OBF-HEX",
                tool="obfuscation_detector",
                confidence=0.8,
                metadata={"match_length": len(match.group())},
            ))

        return findings

    def _check_eval_usage(self, content: str, file_path: str) -> List[FindingResult]:
        findings = []
        if not self.obfuscation_config.enable_eval_detection:
            return findings

        for func in self.obfuscation_config.suspicious_functions:
            pattern = re.compile(rf'\b{re.escape(func)}\s*\(', re.IGNORECASE)
            matches = pattern.finditer(content)

            for match in matches:
                line_num = content[:match.start()].count("\n") + 1
                line_start = max(0, match.start() - 50)
                line_end = min(len(content), match.end() + 50)
                context = content[line_start:line_end]

                findings.append(FindingResult(
                    category=FindingCategory.OBFUSCATION,
                    severity=FindingSeverity.HIGH,
                    title=f"Suspicious Function Usage: {func}",
                    description=f"Usage of potentially dangerous function '{func}' detected",
                    file_path=file_path,
                    line_start=line_num,
                    line_end=line_num,
                    code_snippet=context,
                    rule_id=f"OBF-EVAL-{func.upper()}",
                    tool="obfuscation_detector",
                    confidence=0.85,
                    metadata={"function": func},
                ))

        return findings

    def _check_string_concatenation(self, content: str, file_path: str) -> List[FindingResult]:
        findings = []
        if not self.obfuscation_config.enable_string_concat_detection:
            return findings

        concat_pattern = re.compile(r'(["\'])(?:(?=(\\?))\2.)*?\1\s*\+\s*(["\'])(?:(?=(\\?))\4.)*?\3')
        matches = concat_pattern.finditer(content)

        consecutive_count = 0
        last_end = 0

        for match in matches:
            if match.start() - last_end < 100:
                consecutive_count += 1
            else:
                consecutive_count = 1

            if consecutive_count >= 5:
                line_num = content[:match.start()].count("\n") + 1
                findings.append(FindingResult(
                    category=FindingCategory.OBFUSCATION,
                    severity=FindingSeverity.MEDIUM,
                    title="Excessive String Concatenation",
                    description=f"Detected {consecutive_count} consecutive string concatenations, possible obfuscation",
                    file_path=file_path,
                    line_start=line_num,
                    line_end=line_num,
                    code_snippet=match.group()[:200],
                    rule_id="OBF-CONCAT",
                    tool="obfuscation_detector",
                    confidence=0.6,
                    metadata={"concatenation_count": consecutive_count},
                ))

            last_end = match.end()

        return findings

    def _check_long_lines(self, content: str, file_path: str) -> List[FindingResult]:
        findings = []
        lines = content.split("\n")

        for i, line in enumerate(lines, 1):
            if len(line) > self.obfuscation_config.max_line_length_threshold:
                findings.append(FindingResult(
                    category=FindingCategory.OBFUSCATION,
                    severity=FindingSeverity.LOW,
                    title="Extremely Long Line",
                    description=f"Line length ({len(line)} chars) exceeds threshold ({self.obfuscation_config.max_line_length_threshold}), possible minified/obfuscated code",
                    file_path=file_path,
                    line_start=i,
                    line_end=i,
                    code_snippet=line[:200],
                    rule_id="OBF-LONG-LINE",
                    tool="obfuscation_detector",
                    confidence=0.5,
                    metadata={"line_length": len(line)},
                ))

        return findings