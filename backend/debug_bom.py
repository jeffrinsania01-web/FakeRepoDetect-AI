with open('tests/test_services.py', 'rb') as f:
    content = f.read()
    if content.startswith(b'\xef\xbb\xbf'):
        print('Has UTF-8 BOM')
    else:
        print('No BOM')
    print(f'File size: {len(content)} bytes')
    
    # Check first few lines
    lines = content.split(b'\n')
    for i in range(10):
        print(f'Line {i+1}: {lines[i][:80]!r}')