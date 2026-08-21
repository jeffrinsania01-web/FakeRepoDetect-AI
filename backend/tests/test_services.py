# -*- coding: utf-8 -*-
import pytest
from pathlib import Path
import tempfile

from app.services.preprocessing import RepositoryPreprocessor
from app.services.obfuscation_detection import ObfuscationDetector
from app.services.risk_scoring import RiskScorer, RiskScoreResult
from app.services.explainability import Explainer
from app.services.static_analysis import SecurityPatternAnalyzer
from app.services.base import FindingResult, AnalysisResult
from app.schemas import FindingCategory, FindingSeverity, RiskLevel


class TestRepositoryPreprocessor:
    @pytest.fixture
    def preprocessor(self):
        return RepositoryPreprocessor()

    @pytest.fixture
    def temp_repo(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            repo_path = Path(tmpdir)
            (repo_path / "main.py").write_text("print('hello')\n" * 10)
            (repo_path / "utils.js").write_text("console.log('test');\n" * 5)
            (repo_path / "README.md").write_text("# Test Repo\n")
            (repo_path / ".git").mkdir()
            (repo_path / ".git" / "config").write_text("[core]\n")
            (repo_path / "node_modules").mkdir()
            (repo_path / "node_modules" / "package.json").write_text("{}")
            yield repo_path

    def test_preprocess(self, preprocessor, temp_repo):
        result = preprocessor.preprocess(str(temp_repo))
        assert "files" in result
        assert "statistics" in result
        assert "languages" in result
        assert result["statistics"]["total_files"] >= 2
        assert "python" in result["languages"]
        assert "javascript" in result["languages"]

    def test_get_text_files(self, preprocessor, temp_repo):
        result = preprocessor.preprocess(str(temp_repo))
        text_files = preprocessor.get_text_files(result["files"])
        assert len(text_files) >= 2
        assert all(f.is_text for f in text_files)

    def test_get_files_by_language(self, preprocessor, temp_repo):
        result = preprocessor.preprocess(str(temp_repo))
        py_files = preprocessor.get_files_by_language(result["files"], "python")
        assert len(py_files) == 1
        assert py_files[0].extension == ".py"


class TestObfuscationDetector:
    @pytest.fixture
    def detector(self):
        return ObfuscationDetector()

    @pytest.mark.asyncio
    async def test_high_entropy_detection(self, detector):
        with tempfile.TemporaryDirectory() as tmpdir:
            repo_path = Path(tmpdir)
            # Generate high-entropy content programmatically to avoid encoding issues in test file
            import random
            chars = []
            for i in range(0x100, 0x300):  # Various Unicode blocks
                try:
                    chars.append(chr(i))
                except ValueError:
                    pass
            high_entropy = "".join(chars) * 10  # Repeat to make it long enough
            (repo_path / "obfuscated.js").write_text(high_entropy, encoding="utf-8")
            result = await detector.analyze(str(repo_path))
            entropy_findings = [f for f in result.findings if f.rule_id == "OBF-ENTROPY"]
            assert len(entropy_findings) >= 1

    @pytest.mark.asyncio
    async def test_base64_detection(self, detector):
        with tempfile.TemporaryDirectory() as tmpdir:
            repo_path = Path(tmpdir)
            import base64
            payload = base64.b64encode(b"malicious payload " * 10).decode()
            (repo_path / "script.js").write_text(f"eval(atob('{payload}'))")
            result = await detector.analyze(str(repo_path))
            base64_findings = [f for f in result.findings if f.rule_id == "OBF-BASE64"]
            assert len(base64_findings) >= 1

    @pytest.mark.asyncio
    async def test_eval_detection(self, detector):
        with tempfile.TemporaryDirectory() as tmpdir:
            repo_path = Path(tmpdir)
            (repo_path / "script.js").write_text("eval('malicious code')")
            result = await detector.analyze(str(repo_path))
            eval_findings = [f for f in result.findings if "EVAL" in f.rule_id]
            assert len(eval_findings) >= 1


class TestRiskScorer:
    @pytest.fixture
    def scorer(self):
        return RiskScorer()

    def test_empty_findings(self, scorer):
        result = scorer.calculate_risk([])
        assert result.overall_score == 0.0
        assert result.risk_level == RiskLevel.LOW
        assert len(result.category_scores) == 0

    def test_critical_secret_finding(self, scorer):
        finding = FindingResult(
            category=FindingCategory.SECRET,
            severity=FindingSeverity.CRITICAL,
            title="AWS Secret Key",
            description="Found AWS secret",
            confidence=0.9,
        )
        result = scorer.calculate_risk([finding])
        assert result.overall_score > 0.5
        assert result.risk_level in [RiskLevel.HIGH, RiskLevel.CRITICAL]

    def test_multiple_categories(self, scorer):
        findings = [
            FindingResult(
                category=FindingCategory.SECRET,
                severity=FindingSeverity.HIGH,
                title="Secret 1",
                description="Secret found",
                confidence=0.8,
            ),
            FindingResult(
                category=FindingCategory.OBFUSCATION,
                severity=FindingSeverity.MEDIUM,
                title="Obfuscation 1",
                description="High entropy",
                confidence=0.7,
            ),
            FindingResult(
                category=FindingCategory.NETWORK,
                severity=FindingSeverity.HIGH,
                title="Suspicious URL",
                description="C2 domain",
                confidence=0.85,
            ),
        ]
        result = scorer.calculate_risk(findings)
        assert len(result.category_scores) == 3
        assert result.overall_score > 0.3
        assert result.confidence > 0.5


class TestExplainer:
    @pytest.fixture
    def explainer(self):
        return Explainer()

    @pytest.fixture
    def sample_risk_result(self):
        from app.services.risk_scoring import CategoryScore
        return RiskScoreResult(
            overall_score=0.75,
            risk_level=RiskLevel.HIGH,
            category_scores=[
                CategoryScore(
                    category=FindingCategory.SECRET,
                    score=0.8,
                    max_score=1.0,
                    findings_count=2,
                    weight=0.2,
                    weighted_score=0.16,
                ),
                CategoryScore(
                    category=FindingCategory.NETWORK,
                    score=0.6,
                    max_score=1.0,
                    findings_count=3,
                    weight=0.2,
                    weighted_score=0.12,
                ),
            ],
            severity_distribution={"critical": 1, "high": 2, "medium": 1, "low": 0, "info": 0},
            top_findings=[],
            confidence=0.85,
        )

    @pytest.fixture
    def sample_findings(self):
        return [
            FindingResult(
                category=FindingCategory.SECRET,
                severity=FindingSeverity.CRITICAL,
                title="AWS Secret",
                description="AWS secret key exposed",
                rule_id="DS-AWS_SECRET_KEY",
                confidence=0.9,
            ),
            FindingResult(
                category=FindingCategory.NETWORK,
                severity=FindingSeverity.HIGH,
                title="C2 Domain",
                description="Command and control domain detected",
                rule_id="NET-C2",
                confidence=0.85,
            ),
        ]

    def test_generate_explanation(self, explainer, sample_risk_result, sample_findings):
        result = explainer.generate_explanation(sample_risk_result, sample_findings)
        assert result.executive_summary
        assert result.technical_summary
        assert len(result.risk_factors) == 2
        assert len(result.recommendations) > 0
        assert len(result.feature_importance) > 0
        assert result.category_explanations

    def test_html_report_generation(self, explainer, sample_risk_result, sample_findings):
        result = explainer.generate_explanation(sample_risk_result, sample_findings)
        html = explainer.generate_html_report(result)
        assert "<html>" in html
        assert "FakeRepoDetect-AI Analysis Report" in html
        assert "Risk Score" in html


class TestSecurityPatternAnalyzer:
    @pytest.fixture
    def analyzer(self):
        return SecurityPatternAnalyzer()

    @pytest.fixture
    def fixtures_dir(self):
        return Path(__file__).parent / "fixtures" / "security"

    @pytest.mark.asyncio
    async def test_python_eval_detection(self, analyzer, fixtures_dir):
        repo_path = fixtures_dir
        result = await analyzer.analyze(str(repo_path))
        eval_findings = [f for f in result.findings if f.rule_id == "SEC-PY-EVAL"]
        assert len(eval_findings) >= 1
        assert eval_findings[0].severity == FindingSeverity.CRITICAL

    @pytest.mark.asyncio
    async def test_python_exec_detection(self, analyzer, fixtures_dir):
        repo_path = fixtures_dir
        result = await analyzer.analyze(str(repo_path))
        exec_findings = [f for f in result.findings if f.rule_id == "SEC-PY-EXEC"]
        assert len(exec_findings) >= 1
        assert exec_findings[0].severity == FindingSeverity.CRITICAL

    @pytest.mark.asyncio
    async def test_python_compile_detection(self, analyzer, fixtures_dir):
        repo_path = fixtures_dir
        result = await analyzer.analyze(str(repo_path))
        compile_findings = [f for f in result.findings if f.rule_id == "SEC-PY-COMPILE"]
        assert len(compile_findings) >= 1
        assert compile_findings[0].severity == FindingSeverity.HIGH

    @pytest.mark.asyncio
    async def test_python_os_system_detection(self, analyzer, fixtures_dir):
        repo_path = fixtures_dir
        result = await analyzer.analyze(str(repo_path))
        os_system_findings = [f for f in result.findings if f.rule_id == "SEC-PY-OS-SYSTEM"]
        assert len(os_system_findings) >= 1
        assert os_system_findings[0].severity == FindingSeverity.HIGH

    @pytest.mark.asyncio
    async def test_python_subprocess_shell_detection(self, analyzer, fixtures_dir):
        repo_path = fixtures_dir
        result = await analyzer.analyze(str(repo_path))
        shell_findings = [f for f in result.findings if f.rule_id == "SEC-PY-SUBPROCESS-SHELL"]
        assert len(shell_findings) >= 1
        assert shell_findings[0].severity == FindingSeverity.HIGH

    @pytest.mark.asyncio
    async def test_python_subprocess_detection(self, analyzer, fixtures_dir):
        repo_path = fixtures_dir
        result = await analyzer.analyze(str(repo_path))
        subprocess_findings = [f for f in result.findings if f.rule_id == "SEC-PY-SUBPROCESS"]
        assert len(subprocess_findings) >= 1
        assert subprocess_findings[0].severity == FindingSeverity.MEDIUM

    @pytest.mark.asyncio
    async def test_python_dynamic_import_detection(self, analyzer, fixtures_dir):
        repo_path = fixtures_dir
        result = await analyzer.analyze(str(repo_path))
        dyn_import_findings = [f for f in result.findings if f.rule_id == "SEC-PY-DYNAMIC-IMPORT"]
        assert len(dyn_import_findings) >= 1
        assert dyn_import_findings[0].severity == FindingSeverity.MEDIUM

    @pytest.mark.asyncio
    async def test_python_base64_exec_detection(self, analyzer, fixtures_dir):
        repo_path = fixtures_dir
        result = await analyzer.analyze(str(repo_path))
        b64_findings = [f for f in result.findings if f.rule_id == "SEC-PY-BASE64-EXEC"]
        assert len(b64_findings) >= 1
        assert b64_findings[0].severity == FindingSeverity.CRITICAL

    @pytest.mark.asyncio
    async def test_python_curl_wget_detection(self, analyzer, fixtures_dir):
        repo_path = fixtures_dir
        result = await analyzer.analyze(str(repo_path))
        curl_findings = [f for f in result.findings if f.rule_id == "SEC-PY-CURL-WGET"]
        assert len(curl_findings) >= 1
        assert curl_findings[0].severity == FindingSeverity.HIGH

    @pytest.mark.asyncio
    async def test_python_persistence_detection(self, analyzer, fixtures_dir):
        repo_path = fixtures_dir
        result = await analyzer.analyze(str(repo_path))
        persist_findings = [f for f in result.findings if f.rule_id == "SEC-PY-PERSISTENCE"]
        assert len(persist_findings) >= 1
        assert persist_findings[0].severity == FindingSeverity.HIGH

    @pytest.mark.asyncio
    async def test_javascript_eval_detection(self, analyzer, fixtures_dir):
        repo_path = fixtures_dir
        result = await analyzer.analyze(str(repo_path))
        eval_findings = [f for f in result.findings if f.rule_id == "SEC-JS-EVAL"]
        assert len(eval_findings) >= 1
        assert eval_findings[0].severity == FindingSeverity.CRITICAL

    @pytest.mark.asyncio
    async def test_javascript_function_constructor_detection(self, analyzer, fixtures_dir):
        repo_path = fixtures_dir
        result = await analyzer.analyze(str(repo_path))
        fn_findings = [f for f in result.findings if f.rule_id == "SEC-JS-FUNCTION-CONSTRUCTOR"]
        assert len(fn_findings) >= 1
        assert fn_findings[0].severity == FindingSeverity.CRITICAL

    @pytest.mark.asyncio
    async def test_javascript_settimeout_string_detection(self, analyzer, fixtures_dir):
        repo_path = fixtures_dir
        result = await analyzer.analyze(str(repo_path))
        st_findings = [f for f in result.findings if f.rule_id == "SEC-JS-SETTIMEOUT-STRING"]
        assert len(st_findings) >= 1
        assert st_findings[0].severity == FindingSeverity.HIGH

    @pytest.mark.asyncio
    async def test_javascript_dynamic_import_detection(self, analyzer, fixtures_dir):
        repo_path = fixtures_dir
        result = await analyzer.analyze(str(repo_path))
        dyn_findings = [f for f in result.findings if f.rule_id == "SEC-JS-DYNAMIC-IMPORT"]
        assert len(dyn_findings) >= 1
        assert dyn_findings[0].severity == FindingSeverity.MEDIUM

    @pytest.mark.asyncio
    async def test_javascript_base64_exec_detection(self, analyzer, fixtures_dir):
        repo_path = fixtures_dir
        result = await analyzer.analyze(str(repo_path))
        b64_findings = [f for f in result.findings if f.rule_id == "SEC-JS-BASE64-EXEC"]
        assert len(b64_findings) >= 1
        assert b64_findings[0].severity == FindingSeverity.CRITICAL

    @pytest.mark.asyncio
    async def test_javascript_curl_wget_detection(self, analyzer, fixtures_dir):
        repo_path = fixtures_dir
        result = await analyzer.analyze(str(repo_path))
        curl_findings = [f for f in result.findings if f.rule_id == "SEC-JS-CURL-WGET"]
        assert len(curl_findings) >= 1
        assert curl_findings[0].severity == FindingSeverity.HIGH

    @pytest.mark.asyncio
    async def test_shell_eval_detection(self, analyzer, fixtures_dir):
        repo_path = fixtures_dir
        result = await analyzer.analyze(str(repo_path))
        eval_findings = [f for f in result.findings if f.rule_id == "SEC-SH-EVAL"]
        assert len(eval_findings) >= 1
        assert eval_findings[0].severity == FindingSeverity.CRITICAL

    @pytest.mark.asyncio
    async def test_shell_curl_pipe_detection(self, analyzer, fixtures_dir):
        repo_path = fixtures_dir
        result = await analyzer.analyze(str(repo_path))
        pipe_findings = [f for f in result.findings if f.rule_id == "SEC-SH-CURL-WGET-PIPE"]
        assert len(pipe_findings) >= 1
        assert pipe_findings[0].severity == FindingSeverity.CRITICAL

    @pytest.mark.asyncio
    async def test_shell_chmod_exec_detection(self, analyzer, fixtures_dir):
        repo_path = fixtures_dir
        result = await analyzer.analyze(str(repo_path))
        chmod_findings = [f for f in result.findings if f.rule_id == "SEC-SH-CHMOD-EXEC"]
        assert len(chmod_findings) >= 1
        assert chmod_findings[0].severity == FindingSeverity.HIGH

    @pytest.mark.asyncio
    async def test_shell_persistence_detection(self, analyzer, fixtures_dir):
        repo_path = fixtures_dir
        result = await analyzer.analyze(str(repo_path))
        persist_findings = [f for f in result.findings if f.rule_id == "SEC-SH-PERSISTENCE"]
        assert len(persist_findings) >= 1
        assert persist_findings[0].severity == FindingSeverity.HIGH

    @pytest.mark.asyncio
    async def test_shell_command_substitution_detection(self, analyzer, fixtures_dir):
        repo_path = fixtures_dir
        result = await analyzer.analyze(str(repo_path))
        cmd_findings = [f for f in result.findings if f.rule_id == "SEC-SH-OS-SYSTEM"]
        assert len(cmd_findings) >= 1
        assert cmd_findings[0].severity == FindingSeverity.MEDIUM

    @pytest.mark.asyncio
    async def test_clean_python_no_findings(self, analyzer):
        with tempfile.TemporaryDirectory() as tmpdir:
            repo_path = Path(tmpdir)
            clean_content = (fixtures_dir / "python_clean.py").read_text()
            (repo_path / "clean.py").write_text(clean_content)
            result = await analyzer.analyze(str(repo_path))
            high_findings = [f for f in result.findings if f.severity in (FindingSeverity.HIGH, FindingSeverity.CRITICAL)]
            assert len(high_findings) == 0

    @pytest.mark.asyncio
    async def test_clean_javascript_no_findings(self, analyzer):
        with tempfile.TemporaryDirectory() as tmpdir:
            repo_path = Path(tmpdir)
            clean_content = (fixtures_dir / "javascript_clean.js").read_text()
            (repo_path / "clean.js").write_text(clean_content)
            result = await analyzer.analyze(str(repo_path))
            high_findings = [f for f in result.findings if f.severity in (FindingSeverity.HIGH, FindingSeverity.CRITICAL)]
            assert len(high_findings) == 0

    @pytest.mark.asyncio
    async def test_clean_shell_no_findings(self, analyzer):
        with tempfile.TemporaryDirectory() as tmpdir:
            repo_path = Path(tmpdir)
            clean_content = (fixtures_dir / "shell_clean.sh").read_text()
            (repo_path / "clean.sh").write_text(clean_content)
            result = await analyzer.analyze(str(repo_path))
            high_findings = [f for f in result.findings if f.severity in (FindingSeverity.HIGH, FindingSeverity.CRITICAL)]
            assert len(high_findings) == 0

    def test_supported_languages(self, analyzer):
        languages = analyzer.get_supported_languages()
        assert "python" in languages
        assert "javascript" in languages
        assert "typescript" in languages
        assert "shell" in languages

    def test_rule_count(self, analyzer):
        assert len(analyzer.rules) > 20
        rule_ids = [r.rule_id for r in analyzer.rules]
        assert len(set(rule_ids)) == len(rule_ids)  # All unique

    @pytest.mark.asyncio
    async def test_finding_structure(self, analyzer, fixtures_dir):
        repo_path = fixtures_dir
        result = await analyzer.analyze(str(repo_path))
        
        for finding in result.findings:
            assert finding.file_path is not None
            assert finding.line_start is not None
            assert finding.rule_id is not None
            assert finding.severity in FindingSeverity
            assert finding.category == FindingCategory.STATIC_ANALYSIS
            assert finding.tool == "security_pattern_analyzer"
            assert finding.confidence is not None
            assert 0 <= finding.confidence <= 1
            assert finding.code_snippet is not None
            assert finding.description is not None
            assert finding.title is not None
            assert "secret_type" in finding.metadata or "url" in finding.metadata or "ip" in finding.metadata or "domain" in finding.metadata

    @pytest.mark.asyncio
    async def test_redaction_in_code_snippet(self, analyzer, fixtures_dir):
        repo_path = fixtures_dir
        result = await analyzer.analyze(str(repo_path))
        
        for finding in result.findings:
            assert finding.code_snippet is not None
            assert "[REDACTED]" in finding.code_snippet or finding.metadata.get("masked_value", "") != finding.metadata.get("matched_pattern", "")

    def test_entropy_calculation(self):
        entropy = EntropyAnalyzer.calculate_entropy("abcdefghijklmnopqrstuvwxyz")
        assert entropy > 4.0
        
        low_entropy = EntropyAnalyzer.calculate_entropy("aaaaaaaaaaaaaaaaaaaa")
        assert low_entropy < 1.0

    def test_high_entropy_detection(self):
        high_entropy_string = "abcdefghijklmnopqrstuvwxyz1234567890ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        results = EntropyAnalyzer.find_high_entropy_strings(high_entropy_string, min_length=20, threshold=4.0)
        assert len(results) >= 1
        
        low_entropy_string = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        results = EntropyAnalyzer.find_high_entropy_strings(low_entropy_string, min_length=20, threshold=4.0)
        assert len(results) == 0

    def test_is_high_entropy(self):
        assert EntropyAnalyzer.is_high_entropy("abcdefghijklmnopqrstuvwxyz123456", 4.0)
        assert not EntropyAnalyzer.is_high_entropy("aaaaaaaaaaaaaaaaaaaa", 4.0)

    @pytest.mark.asyncio
    async def test_placeholder_exclusion(self, analyzer):
        with tempfile.TemporaryDirectory() as tmpdir:
            repo_path = Path(tmpdir)
            content = """
YOUR_API_KEY = "YOUR_API_KEY_HERE"
EXAMPLE_API_KEY = "EXAMPLE_API_KEY"
PLACEHOLDER_TOKEN = "INSERT_YOUR_TOKEN_HERE"
TEST_API_KEY = "TEST_API_KEY_12345"
FAKE_SECRET = "FAKE_SECRET_VALUE"
CHANGE_ME = "CHANGE_ME_PLEASE"
TODO_REPLACE = "TODO_REPLACE_WITH_REAL_KEY"
"""
            (repo_path / "placeholders.py").write_text(content)
            result = await analyzer.analyze(str(repo_path))
            high_findings = [f for f in result.findings if f.severity in (FindingSeverity.HIGH, FindingSeverity.CRITICAL)]
            assert len(high_findings) == 0

    @pytest.mark.asyncio
    async def test_real_secrets_not_excluded(self, analyzer):
        with tempfile.TemporaryDirectory() as tmpdir:
            repo_path = Path(tmpdir)
            content = """
REAL_API_KEY = "STRIPE_TEST_KEY_EXAMPLE"
REAL_SECRET = "abcdefghijklmnopqrstuvwxyz1234567890"
REAL_PASSWORD = "MyRealPassword123!"
"""
            (repo_path / "real_secrets.py").write_text(content)
            result = await analyzer.analyze(str(repo_path))
            high_findings = [f for f in result.findings if f.severity in (FindingSeverity.HIGH, FindingSeverity.CRITICAL)]
            assert len(high_findings) >= 3

    @pytest.mark.asyncio
    async def test_finding_metadata(self, analyzer, fixtures_dir):
        repo_path = fixtures_dir
        fake_content = (fixtures_dir / "python_malicious.py").read_text()
        (repo_path / "fake_secrets.py").write_text(fake_content)
        result = await analyzer.analyze(str(repo_path))
        
        for finding in result.findings:
            assert "secret_type" in finding.metadata
            assert "matched_pattern" in finding.metadata
            assert "masked_value" in finding.metadata
            assert "entropy" in finding.metadata
            assert isinstance(finding.metadata["entropy"], float)


if __name__ == "__main__":
    import asyncio
    asyncio.run(test())
