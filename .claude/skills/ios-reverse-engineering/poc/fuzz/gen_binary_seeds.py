#!/usr/bin/env python3
"""Generate structurally valid OSSerializeBinary seed corpus files."""
import struct, os, sys

def u32(val):
    return struct.pack('<I', val & 0xFFFFFFFF)

def aligned(data):
    pad = (4 - len(data) % 4) % 4
    return data + b'\x00' * pad

# Type constants
DICT   = 0x01000000
ARRAY  = 0x02000000
SET    = 0x03000000
NUMBER = 0x04000000
SYMBOL = 0x08000000
STRING = 0x09000000
DATA   = 0x0a000000
BOOL   = 0x0b000000
OBJREF = 0x0c000000
END    = 0x80000000

SIG = b'\xD3\x00\x00\x00'
SIG_IDX = b'\xD4\x00\x00\x00'

def sym(name, end=False):
    b = name.encode() + b'\x00'
    key = SYMBOL | len(b)
    if end: key |= END
    return u32(key) + aligned(b)

def num(val, bits=64, end=False):
    key = NUMBER | bits
    if end: key |= END
    return u32(key) + struct.pack('<Q', val & 0xFFFFFFFFFFFFFFFF)

def string(s, end=False):
    b = s.encode()
    key = STRING | len(b)
    if end: key |= END
    return u32(key) + aligned(b)

def data(raw, end=False):
    key = DATA | len(raw)
    if end: key |= END
    return u32(key) + aligned(raw)

def boolean(val, end=False):
    key = BOOL | (1 if val else 0)
    if end: key |= END
    return u32(key)

def objref(idx, end=False):
    key = OBJREF | idx
    if end: key |= END
    return u32(key)

def dict_start(count, end=False):
    key = DICT | count
    if end: key |= END
    return u32(key)

def array_start(count, end=False):
    key = ARRAY | count
    if end: key |= END
    return u32(key)

def set_start(count, end=False):
    key = SET | count
    if end: key |= END
    return u32(key)

seeds = {}

# 1. Simple dict with one key-value pair
seeds['dict_one_kv'] = SIG + dict_start(1) + sym('key') + string('value', end=True)

# 2. Dict with multiple types
seeds['dict_multi_type'] = SIG + dict_start(4) + \
    sym('num') + num(42, 64) + \
    sym('str') + string('hello') + \
    sym('bool') + boolean(True) + \
    sym('data') + data(b'\xDE\xAD\xBE\xEF', end=True)

# 3. Nested dict inside dict
seeds['dict_nested'] = SIG + dict_start(2) + \
    sym('outer') + dict_start(1) + \
    sym('inner') + num(99, 32, end=True) + \
    sym('flat') + boolean(False, end=True)

# 4. Array with mixed elements
seeds['array_mixed'] = SIG + array_start(4) + \
    num(1, 8) + num(2, 16) + num(3, 32) + string('four', end=True)

# 5. Set with elements
seeds['set_basic'] = SIG + set_start(3) + \
    boolean(True) + num(0, 64) + string('x', end=True)

# 6. Object reference (self-referencing)
seeds['objref'] = SIG + array_start(3) + \
    string('original') + objref(1) + objref(1, end=True)

# 7. Deep nesting (array of arrays)
seeds['deep_nest'] = SIG + array_start(1) + \
    array_start(1) + \
    array_start(1) + \
    array_start(1) + \
    num(0xDEAD, 64, end=True)

# 8. Empty collections
seeds['empty_dict'] = SIG + dict_start(0, end=True)
seeds['empty_array'] = SIG + array_start(0, end=True)

# 9. Dict with many keys (stress capacity)
kv_pairs = b''
for i in range(32):
    kv_pairs += sym(f'k{i}') + num(i, 64)
# Last pair has end bit
kv_pairs_last = sym(f'k32') + num(32, 64, end=True)
seeds['dict_32_keys'] = SIG + dict_start(33) + kv_pairs + kv_pairs_last

# 10. Number edge cases
seeds['num_edges'] = SIG + array_start(6) + \
    num(0, 8) + num(0xFFFFFFFFFFFFFFFF, 64) + \
    num(0x7FFFFFFFFFFFFFFF, 64) + num(0x8000000000000000, 64) + \
    u32(NUMBER | 31) + struct.pack('<Q', struct.unpack('<Q', struct.pack('<d', 3.14))[0]) + \
    u32((NUMBER | 63) | END) + struct.pack('<Q', struct.unpack('<Q', struct.pack('<d', -1e308))[0])

# 11. Indexed format - dict
seeds['indexed_dict'] = SIG_IDX + \
    u32(DICT | 2) + u32(2) + \
    sym('a') + num(1, 64) + \
    sym('b') + num(2, 64, end=True)

# 12. Large data blob
seeds['large_data'] = SIG + dict_start(1) + sym('blob') + data(b'\x41' * 256, end=True)

# 13. Symbols with special characters
seeds['special_syms'] = SIG + dict_start(3) + \
    sym('a.b.c') + boolean(True) + \
    sym('x-y-z') + boolean(False) + \
    sym('IOSurface') + num(0, 64, end=True)

# 14. Object ref chain
seeds['ref_chain'] = SIG + array_start(5) + \
    string('base') + objref(1) + objref(1) + objref(1) + objref(1, end=True)

# 15. Mixed collections
seeds['mixed_collections'] = SIG + dict_start(3) + \
    sym('arr') + array_start(2) + num(1, 64) + num(2, 64, end=True) + \
    sym('s') + set_start(1) + boolean(True, end=True) + \
    sym('d') + dict_start(1) + sym('nested') + string('val', end=True)

# 16. String-as-dict-key (triggers OSString->OSSymbol conversion path)
seeds['string_as_key'] = SIG + dict_start(2) + \
    string('strkey1') + num(100, 64) + \
    string('strkey2') + boolean(True, end=True)

# 17. Many objects to trigger objsArray growth (>64 objects)
many = b''
for i in range(70):
    many += boolean(i % 2)
seeds['many_objs_70'] = SIG + array_start(70) + many[:-4] + boolean(0, end=True)

# 18. Even more objects (>128 to trigger second growth)
many2 = b''
for i in range(130):
    many2 += boolean(i % 2)
seeds['many_objs_130'] = SIG + array_start(130) + many2[:-4] + boolean(0, end=True)

# 19. Deep nesting (12 levels) to stress stack
deep = SIG
for i in range(12):
    deep += array_start(1)
deep += num(0xCAFE, 64)
for i in range(12):
    deep += u32(END | BOOL | 0)  # end-collection booleans
seeds['deep_12'] = deep

# 20. Empty dict then non-empty (len=0 path)
seeds['empty_then_full'] = SIG + array_start(2) + \
    dict_start(0) + \
    dict_start(1) + sym('after_empty') + num(1, 64, end=True)

# 21. End-collection on new collection token (endBit + newCollect)
seeds['end_on_open'] = SIG + array_start(2) + \
    array_start(1) + num(1, 64, end=True) + \
    dict_start(1, end=True) + sym('k') + num(2, 64, end=True)

# 22. Object ref to dict (self-referencing dict value)
seeds['dict_self_ref'] = SIG + dict_start(2) + \
    sym('self') + objref(0) + \
    sym('other') + num(1, 64, end=True)

# 23. Indexed format with array
seeds['indexed_array'] = SIG_IDX + \
    u32(ARRAY | 3) + u32(3) + \
    num(1, 64) + num(2, 64) + num(3, 64, end=True)

# 24. Number with all bit widths in one container
seeds['all_num_widths'] = SIG + array_start(6) + \
    num(0xFF, 8) + num(0xFFFF, 16) + num(0xFFFFFFFF, 32) + \
    num(0xFFFFFFFFFFFFFFFF, 64) + \
    u32(NUMBER | 31) + struct.pack('<Q', struct.unpack('<Q', struct.pack('<d', 1.5))[0]) + \
    u32((NUMBER | 63) | END) + struct.pack('<Q', struct.unpack('<Q', struct.pack('<d', -0.0))[0])

# 25. Large capacity dict (capacity 200, but only 3 keys — exercises capacity mismatch)
seeds['big_cap_dict'] = SIG + dict_start(200) + \
    sym('a') + num(1, 64) + \
    sym('b') + num(2, 64) + \
    sym('c') + num(3, 64, end=True)

# Write seeds
outdir = sys.argv[1] if len(sys.argv) > 1 else 'corpus_binary_structured'
os.makedirs(outdir, exist_ok=True)
for name, payload in seeds.items():
    path = os.path.join(outdir, f'seed_{name}.bin')
    with open(path, 'wb') as f:
        f.write(payload)
    print(f'  {name}: {len(payload)} bytes')

print(f'\nWrote {len(seeds)} seeds to {outdir}/')
