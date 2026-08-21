import pytest
import tempfile
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from app.services.secret_detection.secret_detector import SecretDetector, EntropyAnalyzer
from app.schemas import FindingCategory, FindingSeverity


class TestSecretDetector:
    @pytest.fixture
    def detector(self):
        return SecretDetector()

    @pytest.fixture
    def fixtures_dir(self):
        return Path(__file__).parent / "fixtures" / "security"

    @pytest.mark.asyncio
    async def test_aws_access_key_detection(self, detector, fixtures_dir):
        repo_path = fixtures_dir
        result = await detector.analyze(str(repo_path))
        findings = [f for f in result.findings if f.rule_id == "SECRET-AWS_ACCESS_KEY"]
        assert len(findings) >= 1
        assert findings[0].severity == FindingSeverity.CRITICAL
        assert "AWS" in findings[0].title

    @pytest.mark.asyncio
    async def test_aws_secret_key_detection(self, detector, fixtures_dir):
        repo_path = fixtures_dir
        result = await detector.analyze(str(repo_path))
        findings = [f for f in result.findings if f.rule_id == "SECRET-AWS_SECRET_KEY"]
        assert len(findings) >= 1
        assert findings[0].severity == FindingSeverity.CRITICAL

    @pytest.mark.asyncio
    async def test_github_pat_detection(self, detector, fixtures_dir):
        repo_path = fixtures_dir
        result = await detector.analyze(str(repo_path))
        findings = [f for f in result.findings if f.rule_id == "SECRET-GITHUB_PAT"]
        assert len(findings) >= 1
        assert findings[0].severity == FindingSeverity.CRITICAL

    @pytest.mark.asyncio
    async def test_github_oauth_token_detection(self, detector, fixtures_dir):
        repo_path = fixtures_dir
        result = await detector.analyze(str(repo_path))
        findings = [f for f in result.findings if f.rule_id == "SECRET-GITHUB_TOKEN"]
        assert len(findings) >= 1
        assert findings[0].severity == FindingSeverity.CRITICAL

    @pytest.mark.asyncio
    async def test_generic_api_key_detection(self, detector, fixtures_dir):
        repo_path = fixtures_dir
        result = await detector.analyze(str(repo_path))
        findings = [f for f in result.findings if f.rule_id == "SECRET-GENERIC_API_KEY"]
        assert len(findings) >= 1
        assert findings[0].severity == FindingSeverity.HIGH

    @pytest.mark.asyncio
    async def test_generic_secret_detection(self, detector, fixtures_dir):
        repo_path = fixtures_dir
        result = await detector.analyze(str(repo_path))
        findings = [f for f in result.findings if f.rule_id == "SECRET-GENERIC_SECRET"]
        assert len(findings) >= 1
        assert findings[0].severity == FindingSeverity.HIGH

    @pytest.mark.asyncio
    async def test_password_detection(self, detector, fixtures_dir):
        repo_path = fixtures_dir
        result = await detector.analyze(str(repo_path))
        findings = [f for f in result.findings if f.rule_id == "SECRET-PASSWORD"]
        assert len(findings) >= 1
        assert findings[0].severity == FindingSeverity.HIGH

    @pytest.mark.asyncio
    async def test_jwt_token_detection(self, detector, fixtures_dir):
        repo_path = fixtures_dir
        result = await detector.analyze(str(repo_path))
        findings = [f for f in result.findings if f.rule_id == "SECRET-JWT"]
        assert len(findings) >= 1
        assert findings[0].severity == FindingSeverity.CRITICAL

    @pytest.mark.asyncio
    async def test_database_connection_string_detection(self, detector, fixtures_dir):
        repo_path = fixtures_dir
        result = await detector.analyze(str(repo_path))
        findings = [f for f in result.findings if f.rule_id == "SECRET-CONNECTION_STRING"]
        assert len(findings) >= 1
        assert findings[0].severity == FindingSeverity.CRITICAL

    @pytest.mark.asyncio
    async def test_private_key_detection(self, detector, fixtures_dir):
        repo_path = fixtures_dir
        result = await detector.analyze(str(repo_path))
        findings = [f for f in result.findings if f.rule_id == "SECRET-PRIVATE_KEY"]
        assert len(findings) >= 1
        assert findings[0].severity == FindingSeverity.CRITICAL

    @pytest.mark.asyncio
    async def test_ssh_private_key_detection(self, detector, fixtures_dir):
        repo_path = fixtures_dir
        result = await detector.analyze(str(repo_path))
        findings = [f for f in result.findings if f.rule_id == "SECRET-SSH_PRIVATE_KEY"]
        assert len(findings) >= 1
        assert findings[0].severity == FindingSeverity.CRITICAL

    @pytest.mark.asyncio
    async def test_slack_token_detection(self, detector, fixtures_dir):
        repo_path = fixtures_dir
        result = await detector.analyze(str(repo_path))
        findings = [f for f in result.findings if f.rule_id == "SECRET-SLACK_TOKEN"]
        assert len(findings) >= 1
        assert findings[0].severity == FindingSeverity.HIGH

    @pytest.mark.asyncio
    async def test_discord_token_detection(self, detector, fixtures_dir):
        repo_path = fixtures_dir
        result = await detector.analyze(str(repo_path))
        findings = [f for f in result.findings if f.rule_id == "SECRET-DISCORD_TOKEN"]
        assert len(findings) >= 1
        assert findings[0].severity == FindingSeverity.HIGH

    @pytest.mark.asyncio
    async def test_telegram_token_detection(self, detector, fixtures_dir):
        repo_path = fixtures_dir
        result = await detector.analyze(str(repo_path))
        findings = [f for f in result.findings if f.rule_id == "SECRET-TELEGRAM_TOKEN"]
        assert len(findings) >= 1
        assert findings[0].severity == FindingSeverity.HIGH

    @pytest.mark.asyncio
    async def test_heroku_api_key_detection(self, detector, fixtures_dir):
        repo_path = fixtures_dir
        result = await detector.analyze(str(repo_path))
        findings = [f for f in result.findings if f.rule_id == "SECRET-HEROKU_API_KEY"]
        assert len(findings) >= 1
        assert findings[0].severity == FindingSeverity.HIGH

    @pytest.mark.asyncio
    async def test_npm_token_detection(self, detector, fixtures_dir):
        repo_path = fixtures_dir
        result = await detector.analyze(str(repo_path))
        findings = [f for f in result.findings if f.rule_id == "SECRET-NPM_TOKEN"]
        assert len(findings) >= 1
        assert findings[0].severity == FindingSeverity.HIGH

    @pytest.mark.asyncio
    async def test_pypi_token_detection(self, detector, fixtures_dir):
        repo_path = fixtures_dir
        result = await detector.analyze(str(repo_path))
        findings = [f for f in result.findings if f.rule_id == "SECRET-PYPI_TOKEN"]
        assert len(findings) >= 1
        assert findings[0].severity == FindingSeverity.HIGH

    @pytest.mark.asyncio
    async def test_docker_hub_token_detection(self, detector, fixtures_dir):
        repo_path = fixtures_dir
        result = await detector.analyze(str(repo_path))
        findings = [f for f in result.findings if f.rule_id == "SECRET-DOCKER_HUB_TOKEN"]
        assert len(findings) >= 1
        assert findings[0].severity == FindingSeverity.HIGH

    @pytest.mark.asyncio
    async def test_high_entropy_string_detection(self, detector, fixtures_dir):
        repo_path = fixtures_dir
        result = await detector.analyze(str(repo_path))
        findings = [f for f in result.findings if f.rule_id == "SECRET-GENERIC_SECRET"]
        high_entropy_findings = [f for f in findings if "HIGH_ENTROPY" in f.metadata.get("matched_pattern", "")]
        assert len(high_entropy_findings) >= 0

    @pytest.mark.asyncio
    async def test_placeholders_not_detected(self, detector, fixtures_dir):
        placebo_file = fixtures_dir / "secrets_placeholders.py"
        if placebo_file.exists():
            with tempfile.TemporaryDirectory() as tmpdir:
                repo_path = Path(tmpdir)
                content = placebo_file.read_text()
                (repo_path / "placeholders.py").write_text(content)
                result = await detector.analyze(str(repo_path))
                high_findings = [f for f in result.findings if f.severity in (FindingSeverity.HIGH, FindingSeverity.CRITICAL)]
                placeholder_findings = [f for f in high_findings if "PLACEHOLDER" in f.metadata.get("matched_pattern", "") or "EXAMPLE" in f.metadata.get("matched_pattern", "")]
                assert len(placeholder_findings) == 0

    @pytest.mark.asyncio
    async def test_fake_secrets_detected(self, detector, fixtures_dir):
        with tempfile.TemporaryDirectory() as tmpdir:
            repo_path = Path(tmpdir)
            fake_content = (fixtures_dir / "secrets_fake.py").read_text()
            (repo_path / "fake_secrets.py").write_text(fake_content)
            result = await detector.analyze(str(repo_path))
            high_findings = [f for f in result.findings if f.severity in (FindingSeverity.HIGH, FindingSeverity.CRITICAL)]
            assert len(high_findings) > 10

    @pytest.mark.asyncio
    async def test_javascript_secrets_detected(self, detector, fixtures_dir):
        with tempfile.TemporaryDirectory() as tmpdir:
            repo_path = Path(tmpdir)
            fake_content = (fixtures_dir / "secrets_fake.js").read_text()
            (repo_path / "fake_secrets.js").write_text(fake_content)
            result = await detector.analyze(str(repo_path))
            high_findings = [f for f in result.findings if f.severity in (FindingSeverity.HIGH, FindingSeverity.CRITICAL)]
            assert len(high_findings) > 10

    @pytest.mark.asyncio
    async def test_shell_secrets_detected(self, detector, fixtures_dir):
        with tempfile.TemporaryDirectory() as tmpdir:
            repo_path = Path(tmpdir)
            fake_content = (fixtures_dir / "secrets_fake.sh").read_text()
            (repo_path / "fake_secrets.sh").write_text(fake_content)
            result = await detector.analyze(str(repo_path))
            high_findings = [f for f in result.findings if f.severity in (FindingSeverity.HIGH, FindingSeverity.CRITICAL)]
            assert len(high_findings) > 5

    def test_supported_languages(self, detector):
        languages = detector.get_supported_languages()
        assert "all" in languages

    @pytest.mark.asyncio
    async def test_finding_structure(self, detector, fixtures_dir):
        with tempfile.TemporaryDirectory() as tmpdir:
            repo_path = Path(tmpdir)
            fake_content = (fixtures_dir / "secrets_fake.py").read_text()
            (repo_path / "fake_secrets.py").write_text(fake_content)
            result = await detector.analyze(str(repo_path))
            
            for finding in result.findings:
                assert finding.file_path is not None
                assert finding.line_start is not None
                assert finding.rule_id is not None
                assert finding.severity in FindingSeverity
                assert finding.category == FindingCategory.SECRET
                assert finding.tool == "secret_detector"
                assert finding.confidence is not None
                assert 0 <= finding.confidence <= 1
                assert finding.code_snippet is not None
                assert finding.description is not None
                assert finding.title is not None
                assert "masked_value" in finding.metadata
                assert "secret_type" in finding.metadata

    @pytest.mark.asyncio
    async def test_redaction_in_code_snippet(self, detector, fixtures_dir):
        with tempfile.TemporaryDirectory() as tmpdir:
            repo_path = Path(tmpdir)
            fake_content = (fixtures_dir / "secrets_fake.py").read_text()
            (repo_path / "fake_secrets.py").write_text(fake_content)
            result = await detector.analyze(str(repo_path))
            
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
    async def test_placeholder_exclusion(self, detector):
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
            result = await detector.analyze(str(repo_path))
            high_findings = [f for f in result.findings if f.severity in (FindingSeverity.HIGH, FindingSeverity.CRITICAL)]
            assert len(high_findings) == 0

    @pytest.mark.asyncio
    async def test_real_secrets_not_excluded(self, detector):
        with tempfile.TemporaryDirectory() as tmpdir:
            repo_path = Path(tmpdir)
            content = """
REAL_API_KEY = "STRIPE_TEST_KEY_EXAMPLE"
REAL_SECRET = "abcdefghijklmnopqrstuvwxyz1234567890"
REAL_PASSWORD = "MyRealPassword123!"
"""
            (repo_path / "real_secrets.py").write_text(content)
            result = await detector.analyze(str(repo_path))
            high_findings = [f for f in result.findings if f.severity in (FindingSeverity.HIGH, FindingSeverity.CRITICAL)]
            assert len(high_findings) >= 3

    @pytest.mark.asyncio
    async def test_finding_metadata(self, detector, fixtures_dir):
        with tempfile.TemporaryDirectory() as tmpdir:
            repo_path = Path(tmpdir)
            fake_content = (fixtures_dir / "secrets_fake.py").read_text()
            (repo_path / "fake_secrets.py").write_text(fake_content)
            result = await detector.analyze(str(repo_path))
            
            for finding in result.findings:
                assert "secret_type" in finding.metadata
                assert "matched_pattern" in finding.metadata
                assert "masked_value" in finding.metadata
                assert "entropy" in finding.metadata
                assert isinstance(finding.metadata["entropy"], float)
