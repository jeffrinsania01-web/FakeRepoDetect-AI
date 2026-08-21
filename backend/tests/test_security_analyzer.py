import pytest
import tempfile
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

# Import directly from the module to avoid loading all services
import importlib.util
spec = importlib.util.spec_from_file_location(
    "security_analyzer",
    Path(__file__).parent.parent / "app" / "services" / "static_analysis" / "security_analyzer.py"
)
security_analyzer_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(security_analyzer_module)
SecurityPatternAnalyzer = security_analyzer_module.SecurityPatternAnalyzer

from app.schemas import FindingCategory, FindingSeverity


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
    async def test_clean_python_no_findings(self, analyzer, fixtures_dir):
        with tempfile.TemporaryDirectory() as tmpdir:
            repo_path = Path(tmpdir)
            clean_content = (fixtures_dir / "python_clean.py").read_text()
            (repo_path / "clean.py").write_text(clean_content)
            result = await analyzer.analyze(str(repo_path))
            high_findings = [f for f in result.findings if f.severity in (FindingSeverity.HIGH, FindingSeverity.CRITICAL)]
            assert len(high_findings) == 0

    @pytest.mark.asyncio
    async def test_clean_javascript_no_findings(self, analyzer, fixtures_dir):
        with tempfile.TemporaryDirectory() as tmpdir:
            repo_path = Path(tmpdir)
            clean_content = (fixtures_dir / "javascript_clean.js").read_text()
            (repo_path / "clean.js").write_text(clean_content)
            result = await analyzer.analyze(str(repo_path))
            high_findings = [f for f in result.findings if f.severity in (FindingSeverity.HIGH, FindingSeverity.CRITICAL)]
            assert len(high_findings) == 0

    @pytest.mark.asyncio
    async def test_clean_shell_no_findings(self, analyzer, fixtures_dir):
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
        assert len(set(rule_ids)) == len(rule_ids)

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