import ast
import re
import os
from pathlib import Path
from typing import List, Dict, Any, Optional, Set
from dataclasses import dataclass

from app.services.base import BaseAnalyzer, FindingResult, AnalysisResult
from app.schemas import FindingCategory, FindingSeverity
from app.utils.logging import get_logger

logger = get_logger(__name__)


@dataclass
class SecurityRule:
    rule_id: str
    name: str
    description: str
    severity: FindingSeverity
    languages: List[str]
    pattern: Optional[str] = None
    ast_nodes: Optional[List[str]] = None
    confidence: float = 0.8


class SecurityPatternAnalyzer(BaseAnalyzer):
    def __init__(self, config: Dict[str, Any] = None):
        config = config or {}
        super().__init__(config)
        self.security_config = config.get("security_analysis", {})
        self.rules = self._load_rules()
        self._compile_patterns()

    def _load_rules(self) -> List[SecurityRule]:
        return [
            SecurityRule(
                rule_id="SEC-PY-EVAL",
                name="Dangerous eval() Usage",
                description="Use of eval() with dynamic input can lead to arbitrary code execution",
                severity=FindingSeverity.CRITICAL,
                languages=["python"],
                ast_nodes=["Call"],
                confidence=0.95,
            ),
            SecurityRule(
                rule_id="SEC-PY-EXEC",
                name="Dangerous exec() Usage",
                description="Use of exec() with dynamic input can lead to arbitrary code execution",
                severity=FindingSeverity.CRITICAL,
                languages=["python"],
                ast_nodes=["Call"],
                confidence=0.95,
            ),
            SecurityRule(
                rule_id="SEC-PY-COMPILE",
                name="Dangerous compile() Usage",
                description="Dynamic code compilation via compile() can execute arbitrary code",
                severity=FindingSeverity.HIGH,
                languages=["python"],
                ast_nodes=["Call"],
                confidence=0.9,
            ),
            SecurityRule(
                rule_id="SEC-PY-OS-SYSTEM",
                name="os.system() Command Execution",
                description="Direct shell command execution via os.system() is dangerous",
                severity=FindingSeverity.HIGH,
                languages=["python"],
                ast_nodes=["Call"],
                confidence=0.9,
            ),
            SecurityRule(
                rule_id="SEC-PY-SUBPROCESS-SHELL",
                name="subprocess with shell=True",
                description="Using shell=True in subprocess allows shell injection attacks",
                severity=FindingSeverity.HIGH,
                languages=["python"],
                ast_nodes=["Call"],
                confidence=0.9,
            ),
            SecurityRule(
                rule_id="SEC-PY-SUBPROCESS",
                name="subprocess Command Execution",
                description="Subprocess calls with user input can lead to command injection",
                severity=FindingSeverity.MEDIUM,
                languages=["python"],
                ast_nodes=["Call"],
                confidence=0.7,
            ),
            SecurityRule(
                rule_id="SEC-PY-DYNAMIC-IMPORT",
                name="Dynamic Import",
                description="Dynamic imports via __import__ or importlib can load arbitrary modules",
                severity=FindingSeverity.MEDIUM,
                languages=["python"],
                ast_nodes=["Call"],
                confidence=0.75,
            ),
            SecurityRule(
                rule_id="SEC-PY-BASE64-EXEC",
                name="Base64 Decode and Execute",
                description="Decoding base64 and executing the result is a common obfuscation technique",
                severity=FindingSeverity.CRITICAL,
                languages=["python"],
                pattern=r"base64\.b64decode\([^)]+\).*(?:exec|eval|compile)",
                confidence=0.95,
            ),
            SecurityRule(
                rule_id="SEC-PY-CURL-WGET",
                name="Suspicious Download via curl/wget",
                description="Downloading and executing code from remote sources",
                severity=FindingSeverity.HIGH,
                languages=["python"],
                pattern=r"(?:curl|wget|requests\.get|urllib\.request\.urlopen).*?(?:exec|eval|subprocess|bash|sh)",
                confidence=0.85,
            ),
            SecurityRule(
                rule_id="SEC-PY-PERSISTENCE",
                name="Write to Persistence Location",
                description="Writing to startup locations, crontab, or systemd for persistence",
                severity=FindingSeverity.HIGH,
                languages=["python"],
                pattern=r"(?:/etc/(?:cron|crontab|rc\.d|init\.d)|/etc/systemd|~/\.bashrc|~/\.profile|~/\.bash_profile|%APPDATA%|Startup)",
                confidence=0.8,
            ),
            SecurityRule(
                rule_id="SEC-JS-EVAL",
                name="Dangerous eval() Usage",
                description="Use of eval() with dynamic input can lead to arbitrary code execution",
                severity=FindingSeverity.CRITICAL,
                languages=["javascript", "typescript"],
                pattern=r"\beval\s*\(",
                confidence=0.95,
            ),
            SecurityRule(
                rule_id="SEC-JS-FUNCTION-CONSTRUCTOR",
                name="Function Constructor",
                description="Function constructor with dynamic code is equivalent to eval",
                severity=FindingSeverity.CRITICAL,
                languages=["javascript", "typescript"],
                pattern=r"new\s+Function\s*\(",
                confidence=0.9,
            ),
            SecurityRule(
                rule_id="SEC-JS-SETTIMEOUT-STRING",
                name="setTimeout/setInterval with String",
                description="Passing string to setTimeout/setInterval uses eval internally",
                severity=FindingSeverity.HIGH,
                languages=["javascript", "typescript"],
                pattern=r"(?:setTimeout|setInterval)\s*\(\s*[\"'`]",
                confidence=0.9,
            ),
            SecurityRule(
                rule_id="SEC-JS-DYNAMIC-IMPORT",
                name="Dynamic Import",
                description="Dynamic imports can load arbitrary code",
                severity=FindingSeverity.MEDIUM,
                languages=["javascript", "typescript"],
                pattern=r"import\s*\(\s*[^\)]+\)",
                confidence=0.7,
            ),
            SecurityRule(
                rule_id="SEC-JS-BASE64-EXEC",
                name="Base64 Decode and Execute",
                description="Decoding base64 (atob) and executing via eval/Function",
                severity=FindingSeverity.CRITICAL,
                languages=["javascript", "typescript"],
                pattern=r"(?:atob|btoa|base64).*?(?:eval|Function|setTimeout|setInterval)",
                confidence=0.9,
            ),
            SecurityRule(
                rule_id="SEC-JS-CURL-WGET",
                name="Suspicious Download and Execute",
                description="Fetching remote code and executing it",
                severity=FindingSeverity.HIGH,
                languages=["javascript", "typescript"],
                pattern=r"(?:fetch|axios|XMLHttpRequest).*?(?:eval|Function|document\.write|innerHTML)",
                confidence=0.8,
            ),
            SecurityRule(
                rule_id="SEC-SH-EVAL",
                name="Shell eval Usage",
                description="Using eval in shell scripts executes arbitrary commands",
                severity=FindingSeverity.CRITICAL,
                languages=["shell"],
                pattern=r"\beval\s+",
                confidence=0.95,
            ),
            SecurityRule(
                rule_id="SEC-SH-CURL-WGET-PIPE",
                name="curl/wget Piped to Shell",
                description="Piping downloaded content directly to shell is extremely dangerous",
                severity=FindingSeverity.CRITICAL,
                languages=["shell"],
                pattern=r"(?:curl|wget)\s+[^\s]+\s*\|\s*(?:bash|sh|sh\s+-s)",
                confidence=0.98,
            ),
            SecurityRule(
                rule_id="SEC-SH-CHMOD-EXEC",
                name="chmod +x Followed by Execution",
                description="Making downloaded file executable and running it",
                severity=FindingSeverity.HIGH,
                languages=["shell"],
                pattern=r"chmod\s+\+x\s+[^\s]+\s*(?:;|\n|\&\&|\|).*(?:\./|\bsh\s+|\bbash\s+)",
                confidence=0.85,
            ),
            SecurityRule(
                rule_id="SEC-SH-PERSISTENCE",
                name="Shell Persistence Mechanism",
                description="Adding entries to startup scripts, crontab, or systemd",
                severity=FindingSeverity.HIGH,
                languages=["shell"],
                pattern=r"(?:crontab\s+-e|echo\s+.*>>\s*(?:/etc/cron|\.bashrc|\.profile|\.bash_profile|/etc/rc\.local)|systemctl\s+enable|update-rc\.d)",
                confidence=0.9,
            ),
            SecurityRule(
                rule_id="SEC-SH-OS-SYSTEM",
                name="Shell Command Execution",
                description="Direct execution of commands with user input",
                severity=FindingSeverity.MEDIUM,
                languages=["shell"],
                pattern=r"\$\([^)]*\)|`[^`]*`",
                confidence=0.7,
            ),
        ]

    def _compile_patterns(self):
        for rule in self.rules:
            if rule.pattern:
                rule._compiled_pattern = re.compile(rule.pattern, re.IGNORECASE | re.MULTILINE | re.DOTALL)
            else:
                rule._compiled_pattern = None

    async def analyze(self, repo_path: str, **kwargs) -> AnalysisResult:
        findings = []
        summary = {"files_scanned": 0, "rules_checked": len(self.rules), "findings_by_severity": {}}

        repo_path = Path(repo_path)
        for file_path in repo_path.rglob("*"):
            if not file_path.is_file():
                continue
            if not self._should_analyze(file_path):
                continue

            summary["files_scanned"] += 1
            file_findings = await self._analyze_file(file_path, repo_path)
            findings.extend(file_findings)

        for finding in findings:
            sev = finding.severity.value
            summary["findings_by_severity"][sev] = summary["findings_by_severity"].get(sev, 0) + 1

        return AnalysisResult(findings=findings, summary=summary)

    def get_supported_languages(self) -> List[str]:
        return ["python", "javascript", "typescript", "shell"]

    def _should_analyze(self, file_path: Path) -> bool:
        if file_path.stat().st_size > 1024 * 1024:
            return False
        extensions = {
            ".py": "python",
            ".js": "javascript",
            ".jsx": "javascript",
            ".ts": "typescript",
            ".tsx": "typescript",
            ".sh": "shell",
            ".bash": "shell",
            ".zsh": "shell",
        }
        return file_path.suffix in extensions

    def _get_language(self, file_path: Path) -> str:
        extensions = {
            ".py": "python",
            ".js": "javascript",
            ".jsx": "javascript",
            ".ts": "typescript",
            ".tsx": "typescript",
            ".sh": "shell",
            ".bash": "shell",
            ".zsh": "shell",
        }
        return extensions.get(file_path.suffix, "unknown")

    async def _analyze_file(self, file_path: Path, repo_path: Path) -> List[FindingResult]:
        findings = []
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
            if not content.strip():
                return findings

            language = self._get_language(file_path)
            rel_path = str(file_path.relative_to(repo_path))

            applicable_rules = [r for r in self.rules if language in r.languages]

            if language == "python":
                ast_findings = self._analyze_python_ast(content, rel_path, applicable_rules)
                findings.extend(ast_findings)

            regex_findings = self._analyze_with_regex(content, rel_path, applicable_rules, language)
            findings.extend(regex_findings)

        except Exception as e:
            logger.warning("Failed to analyze file", file=str(file_path), error=str(e))

        return findings

    def _analyze_python_ast(self, content: str, file_path: str, rules: List[SecurityRule]) -> List[FindingResult]:
        findings = []
        try:
            tree = ast.parse(content)
        except SyntaxError:
            return findings

        for node in ast.walk(tree):
            for rule in rules:
                if rule.ast_nodes and node.__class__.__name__ not in rule.ast_nodes:
                    continue

                if rule.rule_id == "SEC-PY-EVAL" and isinstance(node, ast.Call):
                    if self._is_dangerous_call(node, "eval"):
                        findings.append(self._create_finding(node, rule, file_path, content))
                elif rule.rule_id == "SEC-PY-EXEC" and isinstance(node, ast.Call):
                    if self._is_dangerous_call(node, "exec"):
                        findings.append(self._create_finding(node, rule, file_path, content))
                elif rule.rule_id == "SEC-PY-COMPILE" and isinstance(node, ast.Call):
                    if self._is_dangerous_call(node, "compile"):
                        findings.append(self._create_finding(node, rule, file_path, content))
                elif rule.rule_id == "SEC-PY-OS-SYSTEM" and isinstance(node, ast.Call):
                    if self._is_method_call(node, "os", "system"):
                        findings.append(self._create_finding(node, rule, file_path, content))
                elif rule.rule_id == "SEC-PY-SUBPROCESS-SHELL" and isinstance(node, ast.Call):
                    if self._has_shell_true(node):
                        findings.append(self._create_finding(node, rule, file_path, content))
                elif rule.rule_id == "SEC-PY-SUBPROCESS" and isinstance(node, ast.Call):
                    if self._is_subprocess_call(node):
                        findings.append(self._create_finding(node, rule, file_path, content))
                elif rule.rule_id == "SEC-PY-DYNAMIC-IMPORT" and isinstance(node, ast.Call):
                    if self._is_dynamic_import(node):
                        findings.append(self._create_finding(node, rule, file_path, content))

        return findings

    def _is_dangerous_call(self, node: ast.Call, func_name: str) -> bool:
        if isinstance(node.func, ast.Name) and node.func.id == func_name:
            return True
        if isinstance(node.func, ast.Attribute) and node.func.attr == func_name:
            return True
        return False

    def _is_method_call(self, node: ast.Call, module: str, method: str) -> bool:
        if isinstance(node.func, ast.Attribute):
            if node.func.attr == method:
                if isinstance(node.func.value, ast.Name) and node.func.value.id == module:
                    return True
        return False

    def _has_shell_true(self, node: ast.Call) -> bool:
        for keyword in node.keywords:
            if keyword.arg == "shell" and isinstance(keyword.value, ast.Constant) and keyword.value.value is True:
                return True
        return False

    def _is_subprocess_call(self, node: ast.Call) -> bool:
        subprocess_funcs = {"run", "Popen", "call", "check_call", "check_output", "getstatusoutput", "getoutput"}
        if isinstance(node.func, ast.Attribute):
            if node.func.attr in subprocess_funcs:
                if isinstance(node.func.value, ast.Name) and node.func.value.id == "subprocess":
                    return True
        return False

    def _is_dynamic_import(self, node: ast.Call) -> bool:
        if self._is_dangerous_call(node, "__import__"):
            return True
        if isinstance(node.func, ast.Attribute):
            if node.func.attr in {"import_module", "import_module"}:
                if isinstance(node.func.value, ast.Name) and node.func.value.id in {"importlib", "pkgutil"}:
                    return True
        return False

    def _analyze_with_regex(self, content: str, file_path: str, rules: List[SecurityRule], language: str) -> List[FindingResult]:
        findings = []
        lines = content.split("\n")

        for rule in rules:
            if not rule._compiled_pattern:
                continue

            for match in rule._compiled_pattern.finditer(content):
                line_num = content[:match.start()].count("\n") + 1
                line_content = lines[line_num - 1] if 0 <= line_num - 1 < len(lines) else ""

                snippet_start = max(0, line_num - 3)
                snippet_end = min(len(lines), line_num + 2)
                snippet = "\n".join(lines[snippet_start:snippet_end])

                findings.append(FindingResult(
                    category=FindingCategory.STATIC_ANALYSIS,
                    severity=rule.severity,
                    title=rule.name,
                    description=rule.description,
                    file_path=file_path,
                    line_start=line_num,
                    line_end=line_num,
                    code_snippet=snippet,
                    rule_id=rule.rule_id,
                    tool="security_pattern_analyzer",
                    confidence=rule.confidence,
                    metadata={"language": language, "matched_text": match.group()[:100]},
                ))

        return findings

    def _create_finding(self, node: ast.AST, rule: SecurityRule, file_path: str, content: str) -> FindingResult:
        line_num = getattr(node, "lineno", 1)
        lines = content.split("\n")
        line_content = lines[line_num - 1] if 0 <= line_num - 1 < len(lines) else ""

        snippet_start = max(0, line_num - 3)
        snippet_end = min(len(lines), line_num + 2)
        snippet = "\n".join(lines[snippet_start:snippet_end])

        return FindingResult(
            category=FindingCategory.STATIC_ANALYSIS,
            severity=rule.severity,
            title=rule.name,
            description=rule.description,
            file_path=file_path,
            line_start=line_num,
            line_end=getattr(node, "end_lineno", line_num),
            code_snippet=snippet,
            rule_id=rule.rule_id,
            tool="security_pattern_analyzer",
            confidence=rule.confidence,
            metadata={"language": "python"},
        )