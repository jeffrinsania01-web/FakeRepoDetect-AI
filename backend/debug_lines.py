with open('tests/test_services.py', 'rb') as f:
    content = f.read()
lines = content.split(b'\n')
for i in range(58, 65):
    line = lines[i]
    print(f'Line {i+1}: len={len(line)}, starts with 4 spaces: {line.startswith(b"    ")}, starts with tab: {line.startswith(b"\t")}')
    if i == 60:
        print(f'  Full line: {line!r}')