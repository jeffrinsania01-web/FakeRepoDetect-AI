import asyncio
import tempfile
import random
from pathlib import Path
import sys
sys.path.insert(0, '.')

from app.services.obfuscation_detection import ObfuscationDetector

async def test():
    detector = ObfuscationDetector()
    with tempfile.TemporaryDirectory() as tmpdir:
        repo_path = Path(tmpdir)
        # Generate random bytes directly
        random_bytes = bytes(random.getrandbits(8) for _ in range(3200))
        (repo_path / 'obfuscated.js').write_bytes(random_bytes)
        
        content = (repo_path / 'obfuscated.js').read_text(encoding='latin-1', errors='ignore')
        print(f'Content length: {len(content)}')
        print(f'Lines: {content.count(chr(10)) + 1}')
        for i, line in enumerate(content.split('\n')):
            if len(line) >= 50:
                print(f'Line {i}: length={len(line)}')
        
        detector = ObfuscationDetector()
        result = await detector.analyze(str(repo_path))
        print(f'Findings: {len(result.findings)}')
        for f in result.findings:
            entropy = f.metadata.get('entropy')
            print(f'  Rule: {f.rule_id}, Severity: {f.severity}, Entropy: {entropy}')

asyncio.run(test())