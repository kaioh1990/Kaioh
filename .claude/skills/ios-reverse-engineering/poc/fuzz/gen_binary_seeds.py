#!/usr/bin/env python3
"""
Generate seed corpus for the structure-aware IOSurface binary serializer fuzzer.
Each seed is a valid OSUnserializeBinary payload prefixed with a target selector byte
and a surface ID placeholder (0x01000000).

Run: python3 gen_binary_seeds.py corpus/
"""
import struct, os, sys

SIG = 0x000000D3  # kOSSerializeBinarySignature
DICT  = 0x01000000
ARRAY = 0x02000000
NUM   = 0x04000000
SYM   = 0x08000000
STR   = 0x09000000
DATA  = 0x0A000000
BOOL  = 0x0B000000
END   = 0x00000080

def w32(v): return struct.pack('<I', v & 0xFFFFFFFF)
def w64(lo, hi=0): return struct.pack('<II', lo & 0xFFFFFFFF, hi & 0xFFFFFFFF)

def sym(s, end=False):
    b = s.encode() + b'\x00'
    pad = (4 - len(b) % 4) % 4
    return w32(SYM | len(b) | (END if end else 0)) + b + b'\x00' * pad

def num32(v, end=False):
    return w32(NUM | 32 | (END if end else 0)) + w64(v)

def num64(lo, hi, end=False):
    return w32(NUM | 64 | (END if end else 0)) + w64(lo, hi)

def string(s, end=False):
    b = s.encode() + b'\x00'
    pad = (4 - len(b) % 4) % 4
    return w32(STR | len(b) | (END if end else 0)) + b + b'\x00' * pad

def data_blob(raw, end=False):
    pad = (4 - len(raw) % 4) % 4
    return w32(DATA | len(raw) | (END if end else 0)) + raw + b'\x00' * pad

def boolean(v, end=False):
    return w32(BOOL | (1 if v else 0) | (END if end else 0))

def make_set_value_payload(serialized):
    return struct.pack('<I', 1) + serialized

def make_data_prop_payload(index, raw_data):
    return bytes([index]) + raw_data

SEEDS = []

# Simple dict with one number
s = w32(SIG) + w32(DICT | 2) + sym("IOSurfaceAllocSize") + num32(4096, end=True)
SEEDS.append(("set_value_simple_num", 0, make_set_value_payload(s)))

# Dict with string value
s = w32(SIG) + w32(DICT | 2) + sym("test") + string("hello", end=True)
SEEDS.append(("set_value_string", 0, make_set_value_payload(s)))

# Dict with data blob
s = w32(SIG) + w32(DICT | 2) + sym("k") + data_blob(b'\x41' * 64, end=True)
SEEDS.append(("set_value_data", 0, make_set_value_payload(s)))

# Dict with boolean
s = w32(SIG) + w32(DICT | 2) + sym("IOSurfaceIsGlobal") + boolean(True, end=True)
SEEDS.append(("set_value_bool", 0, make_set_value_payload(s)))

# Dict with 64-bit number
s = w32(SIG) + w32(DICT | 2) + sym("IOSurfaceAllocSize") + num64(0xDEADBEEF, 0xCAFEBABE, end=True)
SEEDS.append(("set_value_num64", 0, make_set_value_payload(s)))

# Multiple keys
s = (w32(SIG) + w32(DICT | 6) +
     sym("IOSurfaceWidth") + num32(1920) +
     sym("IOSurfaceHeight") + num32(1080) +
     sym("IOSurfaceBytesPerRow") + num32(7680, end=True))
SEEDS.append(("set_value_multi", 0, make_set_value_payload(s)))

# Nested dict
s = (w32(SIG) + w32(DICT | 2) +
     sym("IOSurfacePlaneInfo") +
     w32(DICT | 4 | END) +
       sym("IOSurfaceWidth") + num32(640) +
       sym("IOSurfaceHeight") + num32(480, end=True))
SEEDS.append(("set_value_nested", 0, make_set_value_payload(s)))

# Array value
s = (w32(SIG) + w32(DICT | 2) +
     sym("test") +
     w32(ARRAY | 3 | END) +
       num32(1) + num32(2) + num32(3, end=True))
SEEDS.append(("set_value_array", 0, make_set_value_payload(s)))

# Large data blob
s = w32(SIG) + w32(DICT | 2) + sym("k") + data_blob(b'\x42' * 1000, end=True)
SEEDS.append(("set_value_large_data", 0, make_set_value_payload(s)))

# Many small keys
parts = w32(SIG) + w32(DICT | 20)
for i in range(10):
    end = (i == 9)
    parts += sym(f"k{i:03d}") + num32(i, end=end)
SEEDS.append(("set_value_many_keys", 0, make_set_value_payload(parts)))

# get_value
s = w32(SIG) + w32(DICT | 2) + sym("IOSurfaceAllocSize") + num32(0, end=True)
SEEDS.append(("get_value_simple", 1, make_set_value_payload(s)))

# remove_value
s = w32(SIG) + w32(DICT | 2) + sym("test") + num32(0, end=True)
SEEDS.append(("remove_value", 2, make_set_value_payload(s)))

# data property seeds
for idx in range(6):
    SEEDS.append((f"data_prop_{idx}_small", 3, make_data_prop_payload(idx, b'\xCC' * 16)))
    SEEDS.append((f"data_prop_{idx}_large", 3, make_data_prop_payload(idx, b'\xDD' * 1024)))

# data property OOB index
SEEDS.append(("data_prop_oob_idx6", 3, make_data_prop_payload(6, b'\xEE' * 16)))
SEEDS.append(("data_prop_oob_idx7", 3, make_data_prop_payload(7, b'\xFF' * 16)))

# get_data_property
for idx in range(6):
    SEEDS.append((f"get_data_prop_{idx}", 4, bytes([idx])))

# cv_bridged
s = w32(SIG) + w32(DICT | 4) + sym("CVImageBufferYCbCrMatrix") + string("ITU_R_601_4") + sym("CVImageBufferColorPrimaries") + string("ITU_R_709_2", end=True)
SEEDS.append(("cv_bridged_keys", 5, make_set_value_payload(s)))

# gfx comm page
SEEDS.append(("gfx_comm_page", 6, b'\x00'))

# set-then-get
s = w32(SIG) + w32(DICT | 2) + sym("test") + num32(0x41414141, end=True)
payload = make_set_value_payload(s)
SEEDS.append(("set_then_get", 7, payload + payload))

# data prop sequence
SEEDS.append(("data_prop_sequence", 8, bytes([0]) + b'\xAA' * 512))

# Deeply nested
s = (w32(SIG) + w32(DICT | 2) +
     sym("a") +
     w32(DICT | 2 | END) +
       sym("b") +
       w32(DICT | 2 | END) +
         sym("c") +
         w32(DICT | 2 | END) +
           sym("d") + num32(42, end=True))
SEEDS.append(("nested_4_deep", 0, make_set_value_payload(s)))

# Empty nested dict
s = w32(SIG) + w32(DICT | 2) + sym("test") + w32(DICT | 0 | END)
SEEDS.append(("empty_nested_dict", 0, make_set_value_payload(s)))

# Zero-length data
s = w32(SIG) + w32(DICT | 2) + sym("k") + data_blob(b'', end=True)
SEEDS.append(("zero_len_data", 0, make_set_value_payload(s)))

# Max-length symbol key
long_key = "A" * 255
s = w32(SIG) + w32(DICT | 2) + sym(long_key) + num32(1, end=True)
SEEDS.append(("long_key", 0, make_set_value_payload(s)))

# Write seeds
outdir = sys.argv[1] if len(sys.argv) > 1 else "corpus"
os.makedirs(outdir, exist_ok=True)

for name, target, payload in SEEDS:
    full = bytes([target]) + payload
    path = os.path.join(outdir, name)
    with open(path, 'wb') as f:
        f.write(full)

print(f"Generated {len(SEEDS)} seeds in {outdir}/")
targets = ["set_value", "get_value", "remove_value", "set_data_prop",
           "get_data_prop", "cv_bridged", "gfx_comm", "set_then_get", "data_seq"]
for name, target, payload in SEEDS:
    print(f"  {name:30s}  target={targets[target]:15s}  {len(payload):5d} bytes")
