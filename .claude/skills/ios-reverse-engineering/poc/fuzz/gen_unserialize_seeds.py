#!/usr/bin/env python3
"""Generate deep seeds for iokit_unserialize_deep_fuzz.

Each seed is prefixed with a mode byte (0-7) matching the fuzzer's switch cases.
"""
import os, sys, struct

def write_seed(outdir, name, data):
    path = os.path.join(outdir, name)
    with open(path, 'wb') as f:
        f.write(data)

def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else 'seeds_unserialize'
    os.makedirs(outdir, exist_ok=True)
    n = 0

    # Mode 0: Raw XML unserialize
    xmls = [
        b'<dict><key>a</key><integer>1</integer></dict>',
        b'<dict><key>a</key><string>hello</string></dict>',
        b'<dict><key>a</key><data>AQID</data></dict>',
        b'<dict><key>a</key><true/></dict>',
        b'<dict><key>a</key><false/></dict>',
        b'<dict><key>a</key><array><integer>1</integer><integer>2</integer></array></dict>',
        b'<dict><key>a</key><dict><key>b</key><integer>42</integer></dict></dict>',
        b'<dict><key>a</key><integer size="64">18446744073709551615</integer></dict>',
        b'<dict><key>a</key><integer size="32">4294967295</integer></dict>',
        b'<dict><key>a</key><integer>-1</integer></dict>',
        b'<set><integer>1</integer><integer>2</integer><integer>3</integer></set>',
        # Cross-references
        b'<dict><key>a</key><array ID="1"><integer>1</integer></array><key>b</key><reference IDREF="1"/></dict>',
        # Empty containers
        b'<dict></dict>',
        b'<array></array>',
        b'<set></set>',
        # Nested sets
        b'<set><set><integer>1</integer></set><integer>2</integer></set>',
        # Very long key
        b'<dict><key>' + b'A' * 1000 + b'</key><integer>1</integer></dict>',
        # Very long string value
        b'<dict><key>k</key><string>' + b'B' * 2000 + b'</string></dict>',
        # Unicode in key
        b'<dict><key>\xc3\xa9\xc3\xa0\xc3\xbc</key><integer>1</integer></dict>',
        # Duplicate keys
        b'<dict><key>a</key><integer>1</integer><key>a</key><integer>2</integer></dict>',
        # Null bytes in data
        b'<dict><key>d</key><data>AAAAAAAAAA==</data></dict>',
        # Many keys
        b'<dict>' + b''.join(b'<key>k%d</key><integer>%d</integer>' % (i, i) for i in range(50)) + b'</dict>',
        # Size attribute variations
        b'<dict><key>v</key><integer size="8">255</integer></dict>',
        b'<dict><key>v</key><integer size="16">65535</integer></dict>',
        # Negative size
        b'<dict><key>v</key><integer size="-1">42</integer></dict>',
        # Huge size
        b'<dict><key>v</key><integer size="999999">42</integer></dict>',
        # Mixed nesting
        b'<dict><key>a</key><array><dict><key>b</key><set><integer>1</integer></set></dict></array></dict>',
    ]
    for xml in xmls:
        write_seed(outdir, f'mode0_{n:03d}.seed', b'\x00' + xml)
        n += 1

    # Mode 1: Roundtrip serialize/unserialize
    for xml in xmls[:10]:
        write_seed(outdir, f'mode1_{n:03d}.seed', b'\x01' + xml)
        n += 1

    # Mode 2: IOSurface-specific wrapping
    for i in range(10):
        payload = struct.pack('<III', 1024 * (i+1), 64 + i, 64 + i)
        payload += bytes([i % 4])  # value type
        payload += struct.pack('<I', 0xdeadbeef + i)
        write_seed(outdir, f'mode2_{n:03d}.seed', b'\x02' + payload)
        n += 1

    # Mode 3: Deep nesting
    for depth in [1, 2, 4, 8, 16, 32, 64, 100, 127, 128]:
        write_seed(outdir, f'mode3_{n:03d}.seed', b'\x03' + bytes([depth]))
        n += 1

    # Mode 4: Malformed XML
    malformed = [
        b'\x04\x00<?xml version="1.0"?><dict><key>a</key>',  # unclosed
        b'\x04\x01<?xml version="1.0"?><dict><key></key><integer>1</integer></dict>',  # empty key
        b'\x04\x00<dict><integer>1</integer></dict>',  # integer without key
        b'\x04\x00<dict><key>a</key></dict>',  # key without value
        b'\x04\x00<dict><key>a</key><unknown>x</unknown></dict>',  # unknown tag
        b'\x04\x00<dict><key>a</key><integer>not_a_number</integer></dict>',
        b'\x04\x00<dict><key>a</key><integer>99999999999999999999999</integer></dict>',
        b'\x04\x00<dict><key>a</key><data>!!!invalid_base64!!!</data></dict>',
        b'\x04\x01' + b'<' * 500,  # many open tags
        b'\x04\x00' + b'>' * 500,  # many close brackets
        b'\x04\x00<dict>\x00\x00\x00</dict>',  # null bytes
        b'\x04\x00<dict><key>a</key><integer>0x' + b'F' * 100 + b'</integer></dict>',
    ]
    for m in malformed:
        write_seed(outdir, f'mode4_{n:03d}.seed', m)
        n += 1

    # Mode 5: Large integer edge cases
    for val in [0, 1, 0x7f, 0x80, 0xff, 0x7fff, 0x8000, 0xffff,
                0x7fffffff, 0x80000000, 0xffffffff,
                0x7fffffffffffffff, 0x8000000000000000, 0xffffffffffffffff]:
        write_seed(outdir, f'mode5_{n:03d}.seed', b'\x05' + struct.pack('<Q', val))
        n += 1

    # Mode 6: Cross-reference abuse
    for id1, id2 in [(1, 1), (1, 2), (0, 1), (999, 999), (1, 0)]:
        write_seed(outdir, f'mode6_{n:03d}.seed',
                   b'\x06' + struct.pack('<II', id1, id2))
        n += 1

    # Mode 7: Raw creative bytes
    raw_patterns = [
        b'\x07bplist00',  # binary plist header
        b'\x07<?xml',
        b'\x07<plist',
        b'\x07\xff\xfe',  # UTF-16 BOM
        b'\x07\xef\xbb\xbf',  # UTF-8 BOM
        b'\x07' + bytes(range(256)),  # all byte values
    ]
    for r in raw_patterns:
        write_seed(outdir, f'mode7_{n:03d}.seed', r)
        n += 1

    print(f'Generated {n} seeds in {outdir}/')

if __name__ == '__main__':
    main()
