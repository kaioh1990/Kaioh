#!/usr/bin/env python3
"""Generate seed corpus for iosurface_value_fuzz."""
import os, struct

os.makedirs("seeds_value", exist_ok=True)

def write_seed(name, data):
    with open(f"seeds_value/{name}", "wb") as f:
        f.write(data)

# Wire format: [0]=selector(0-3), [1]=format(0-7), [2]=flags, [3]=vlen, [4..]=payload

# set_value with simple XML dict
for i, sel in enumerate([0, 1, 2, 3]):  # 9, 10, 11, 26
    for fmt in range(8):
        payload = b'<key>test</key><integer>42</integer>'
        write_seed(f"sel{sel}_fmt{fmt}_basic",
            bytes([sel, fmt, 0, 0]) + payload)

# Key-value format with every known IOSurface key
keys = [
    "IOSurfaceAllocSize", "IOSurfaceWidth", "IOSurfaceHeight",
    "IOSurfaceBytesPerRow", "IOSurfacePixelFormat",
    "IOSurfaceBytesPerElement", "IOSurfaceElementWidth",
    "IOSurfaceElementHeight", "IOSurfaceOffset",
    "IOSurfacePlaneInfo", "IOSurfaceCacheMode",
]
for j, k in enumerate(keys):
    # format=2 (key-value XML), key_index=j
    write_seed(f"key_{k[:20]}",
        bytes([0, 2, 0, 0, j, 0]) + struct.pack("<I", 0xDEADBEEF))

# Nested dicts at various depths
for depth in [1, 4, 8, 16, 31]:
    write_seed(f"nested_d{depth}",
        bytes([0, 3, 0, 0, depth, 99]))

# Large arrays
for count in [1, 8, 32, 63]:
    write_seed(f"array_n{count}",
        bytes([0, 4, 0, 0, count]) + bytes(range(min(count, 255))))

# Binary plist seeds
write_seed("bplist_empty",
    bytes([0, 6, 0, 0]) + b'\x00' * 20)
write_seed("bplist_dict",
    bytes([0, 6, 0, 0]) + b'\xd1\x01\x02\x50\x51\x61\x10\x2a')

# Edge cases: huge value, zero-length, max flags
write_seed("flags_ff", bytes([0, 0, 0xFF, 0xFF]) + b'\x00' * 100)
write_seed("empty_payload", bytes([0, 7, 0, 0]))

# Interesting integer values that might trigger overflow
for val in [0, 1, 0x7F, 0x80, 0xFF, 0xFFFF, 0x7FFFFFFF, 0xFFFFFFFF]:
    xml = f'<key>IOSurfaceAllocSize</key><integer>{val}</integer>'.encode()
    write_seed(f"int_{val:x}", bytes([0, 0, 0, 0]) + xml)

# Multiple keys in one dict
multi = (b'<key>IOSurfaceWidth</key><integer>99999999</integer>'
         b'<key>IOSurfaceHeight</key><integer>99999999</integer>'
         b'<key>IOSurfaceBytesPerRow</key><integer>99999999</integer>')
write_seed("multi_keys_overflow", bytes([0, 1, 0, 0]) + multi)

# Malformed XML to stress the parser
malformed = [
    b'<dict><key>a</key>',       # unclosed
    b'<dict></dict></dict>',     # extra close
    b'<key></key><integer/>',    # empty key
    b'\x00\x00\x00\x00',        # nulls
    b'\xff\xfe' + b'\x00' * 20, # BOM + nulls
    b'<?xml version="1.0"?>' + b'<' * 1000,  # many opens
]
for i, m in enumerate(malformed):
    write_seed(f"malformed_{i}", bytes([0, 0, 0, 0]) + m)

print(f"Generated {len(os.listdir('seeds_value'))} seeds in seeds_value/")
