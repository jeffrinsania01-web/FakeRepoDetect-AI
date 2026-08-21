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
        random_bytes = bytes(random.getrandbits(8) for _ in range(3200))
        (repo_path / 'obfuscated.js').write_bytes(random_bytes)
        
        # Check with UTF-8 (what the detector uses)
        content = (repo_path / 'obfuscated.js').read_text(encoding='utf-8', errors='ignore')
        print(f'UTF-8 Content length: {len(content)}')
        print(f'Lines: {content.count(chr(10)) + 1}')
        
        lines = content.split('\n')
        for i, line in enumerate(lines):
            if len(line) >= 50:
                entropy = ObfuscationDetector()._calculate_entropy(line)
                if entropy >= 7.5:
                    print(f'Line {i}: length={len(line)}, entropy={entropy:.2f} - WILL TRIGGER')
                else:
                    print(f'Line {i}: length={len(line)}, entropy={entropy:.2f} - below threshold')
        
        result = await ObfuscationDetector().analyze(str(repo_path))
        entropy_findings = [f for f in result.findings if f.rule_id == 'OBF-ENTROPY']
        print(f'Findings: {len(entropy_findings)}')
        for f in entropy_findings:
            entropy = f.metadata.get('entropy')
            print(f'  Rule: {f.rule_id}, Severity: {f.severity}, Entropy: {entropy}')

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
        random_bytes = bytes(random.getrandbits(8) for _ in range(3200))
        (repo_path / 'obfuscated.js').write_bytes(random_bytes)
        result = await detector.analyze(str(repo_path))
        entropy_findings = [f for f in result.findings if f.rule_id == 'OBF-ENTROPY']
        print(f'Findings: {len(entropy_findings)}')
        for f in entropy_findings:
            entropy = f.metadata.get('entropy')
            print(f'  Rule: {f.rule_id}, Severity: {f.severity}, Entropy: {entropy}')

asyncio.run(test())