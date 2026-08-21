# Check if characters can be encoded in UTF-8
chars = []
for i in range(0x100, 0x300):
    try:
        chars.append(chr(i))
    except ValueError:
        pass

high_entropy = "".join(chars) * 10
print(f'Length: {len(high_entropy)}')
print(f'Unique chars: {len(set(high_entropy))}')

# Check for surrogates
for i, c in enumerate(high_entropy):
    if ord(c) > 0x10FFFF:
        print(f'Invalid char at pos {i}: {ord(c)}')
        break
else:
    print('All chars valid')

# Try to encode
try:
    encoded = high_entropy.encode('utf-8')
    print(f'UTF-8 encoded length: {len(high_entropy.encode("utf-8"))}')
except UnicodeEncodeError as e:
    print(f'UTF-8 encode error: {e}')
    # Find problematic char
    for i, c in enumerate(high_entropy):
        try:
            c.encode('utf-8')
        except UnicodeEncodeError:
            print(f'Problem at position {i}: char={high_entropy[i]!r}, ord={ord(high_entropy[i])}')
            break

# Check what chars are in the string
char_set = set(high_entropy)
print(f'Unique chars: {len(char_set)}')
max_ord = max(ord(c) for c in high_entropy)
min_ord = min(ord(c) for c in high_entropy)
print(f'Ord range: {min_ord} to {max_ord}')