import asyncio
import tempfile
import random
from pathlib import Path
import sys
sys.path.insert(0, ".")

from app.services.obfuscation_detection import ObfuscationDetector

async def test():
    detector = ObfuscationDetector()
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
            print(f"Findings: {len(entropy_findings)}")
            for f in entropy_findings:
                entropy = f.metadata.get("entropy")
                print(f"  Rule: {f.rule_id}, Severity: {f.severity}, Entropy: {entropy}")
            return len(entropy_findings) >= 1

asyncio.run(test())