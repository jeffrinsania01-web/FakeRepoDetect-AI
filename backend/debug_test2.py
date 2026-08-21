import tempfile
import random
from pathlib import Path
import sys
sys.path.insert(0, '.')

from app.services.obfuscation_detection import ObfuscationDetector

with tempfile.TemporaryDirectory() as tmpdir:
    repo_path = Path(tmpdir)
    
    # Read the fixture content
    with open('tests/fixtures/security/javascript_malicious.js', 'r', encoding='utf-8') as f:
        content = f.read()
    
    print(f'Original content length: {len(content)}')
    
    # Write with UTF-8
    (repo_path / 'obfuscated.js').write_text(Path('tests/fixtures/security/javascript_malicious.js').read_text(encoding='utf-8'), encoding='utf-8')
    
    # Check what was written
    content_read = Path('tests/fixtures/security/javascript_malicious.js').read_text(encoding='utf-8')
    print(f'Original length: {len(Path("tests/fixtures/security/javascript_malicious.js").read_text(encoding="utf-8"))}')
    
    content_read = Path('tests/fixtures/security/javascript_malicious.js').read_text(encoding='utf-8')
    print(f'Original length: {len(content)}')
    
    # Check lines
    lines = content.split('\n')
    for i, line in enumerate(content.split('\n')):
        if 'obfuscatedPayload' in line:
            print(f'Found obfuscated line at {i}: length={len(line)}')
            break
    
    # Write with UTF-8
    (Path('tests/fixtures/security/javascript_malicious.js').read_text(encoding='utf-8'))