import asyncio
import tempfile
import shutil
from pathlib import Path
import sys
sys.path.insert(0, '.')

from app.services.network_detection import NetworkDetector
from app.services.secret_detection import SecretDetector
from app.services.obfuscation_detection import ObfuscationDetector

async def test():
    # Create a temp directory with our test fixtures
    with tempfile.TemporaryDirectory() as tmpdir:
        repo_path = Path(tmpdir)
        
        # Copy all test fixtures
        fixtures_dir = Path('tests/fixtures/security')
        for fixture in ['secrets_fake.py', 'secrets_fake.js', 'secrets_fake.sh', 
                        'network_fake.py', 'network_fake.js', 'network_fake.sh', 
                        'network_placeholders.py', 'network_placeholders.js', 'network_placeholders.sh',
                        'python_clean.py', 'javascript_clean.js', 'shell_clean.sh']:
            src = Path('tests/fixtures/security') / fixture
            if src.exists():
                shutil.copy(src, repo_path / fixture)
        
        # Run network detector
        detector = NetworkDetector()
        result = await detector.analyze(str(repo_path))
        
        print(f'=== NETWORK DETECTION SCAN RESULTS ===')
        print(f'Files scanned: {result.summary["files_analyzed"]}')
        print(f'Total findings: {result.summary["total_findings"]}')
        print(f'URLs found: {result.summary["urls_found"]}')
        print(f'IPs found: {result.summary["ips_found"]}')
        print(f'Suspicious items (HIGH/CRITICAL): {result.summary["suspicious_items"]}')
        print()
        
        # Count by rule
        categories = {}
        for f in result.findings:
            rule = f.rule_id
            cat = rule.split('-')[1] if '-' in rule else rule
            categories[cat] = categories.get(cat, 0) + 1
        
        print('Findings by rule category:')
        for cat, count in sorted(categories.items()):
            print(f'  {cat}: {count}')

asyncio.run(test())