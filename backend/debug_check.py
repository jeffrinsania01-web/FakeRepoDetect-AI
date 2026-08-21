with open('tests/test_services.py', 'rb') as f:
    content = f.read()
    if content.startswith(b'\xef\xbb\xbf'):
        print('Has UTF-8 BOM')
    else:
        print('No BOM')
    
    lines = content.split(b'\n')
    line60 = lines[59]
    print(f'Line 60: {line60!r}')
    print(f'First 10 bytes: {line60[:10]!r}')
    print(f'Starts with 4 spaces: {line60.startswith(b"    ")}')