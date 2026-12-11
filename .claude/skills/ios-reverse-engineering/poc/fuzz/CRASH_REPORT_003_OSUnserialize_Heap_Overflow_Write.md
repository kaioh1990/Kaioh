# CRASH REPORT #003 — Heap Buffer Overflow (WRITE) in OSUnserialize Classic Parser

## Classification
- **Type**: Heap buffer overflow (WRITE)
- **Severity**: HIGH — arbitrary-length heap write past allocation boundary
- **Component**: xnu kernel — `libkern/c++/OSUnserialize.y`, `<data>` hex parsing (lexer)
- **Source file**: `xnu/libkern/c++/OSUnserialize.y` lines ~413–467
- **Generated file**: `xnu/libkern/c++/OSUnserialize.cpp` (bison output + header pasted)
- **Discovery method**: Manual source code audit of xnu open-source release
- **Confirmed**: ASan reproduction on macOS arm64e (Apple M1 Max)
- **Date**: 2026-12-11

## Bug Summary

The `OSUnserialize` "classic" parser's `<data>` hex processing allocates a fixed
4096-byte buffer (`OSDATA_ALLOC_SIZE`) and enters a loop writing decoded hex bytes.
When the buffer is full, it calls `realloc()` — but passes `buflen` (which is never
updated from its initial 4096) as the new size, meaning:

1. **First realloc**: `realloc(start, 4096, 4096)` — no-op, buffer stays 4096 bytes
2. `d = start + 4096` — pointer now at first OOB byte
3. **Loop continues writing** — unbounded heap overflow

The kernel source has `assert(buflen == oldsize)` which would catch this in a debug
kernel, but `assert()` compiles to nothing in release builds.

## Root Cause

```c
// xnu/libkern/c++/OSUnserialize.y, inside yylex(), ~line 413
if (c == '<') {
    unsigned char *d, *start, *lastStart;
    size_t buflen = OSDATA_ALLOC_SIZE;    // 4096 — NEVER UPDATED
    start = lastStart = d = (unsigned char *)malloc(buflen);
    
    // ... loop decoding hex bytes, incrementing d ...
    
    d++;
    if ((d - lastStart) >= OSDATA_ALLOC_SIZE) {
        int oldsize = d - start;
        assert(buflen == oldsize);        // compiled out in release!
        // BUG: nsize = buflen = 4096, doesn't grow
        start = (unsigned char *)realloc(start, oldsize, buflen);
        d = lastStart = start + oldsize;  // d past the buffer
    }
}
```

The `realloc(start, oldsize, buflen)` macro expands to:
```c
krealloc_data(addr, osize, nsize, Z_WAITOK_ZERO | VM_KERN_MEMORY_LIBKERN)
```

Where `nsize = buflen = 4096` always. On the first trigger, `osize = 4096` too,
so it's a no-op. On subsequent triggers `osize > buflen`, meaning the kernel
allocator would be asked to SHRINK the buffer.

## The Fix (Missing)

The code should update `buflen` after reallocation:
```c
buflen *= 2;  // or buflen += OSDATA_ALLOC_SIZE
start = (unsigned char *)realloc(start, oldsize, buflen);
```

## ASan Reproduction

```
==7796==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x621000002500
WRITE of size 1 at 0x621000002500 thread T0
    #0 in test_data_parsing osunserialize_classic_realloc_test.c
    #1 in main osunserialize_classic_realloc_test.c:126

0x621000002500 is located 0 bytes after 4096-byte region
[0x621000001500,0x621000002500)
allocated by thread T0 here:
    #0 in realloc (libclang_rt.asan_osx_dynamic.dylib)
    #1 in test_data_parsing osunserialize_classic_realloc_test.c:89

SUMMARY: AddressSanitizer: heap-buffer-overflow in test_data_parsing
```

## Triggering Input

Any "classic" format `<data>` block with more than 4096 hex byte-pairs:
```
< 0001 0203 0405 ... (repeat to >4096 pairs) ... >
```

## Exploitation Potential

- **Write primitive**: Attacker controls the content written (hex-decoded bytes) and
  the overflow length (number of bytes past 4096). This is a linear heap overflow
  with controlled content.
- **Heap layout**: The overflow writes into adjacent heap objects in the kernel's
  `kalloc_data` zone. With heap shaping, adjacent objects could be kernel structures
  with function pointers or length fields.
- **Kernel impact**: If reachable, this could allow kernel code execution via
  corrupted vtable pointers or length-based secondary overflows.

## Reachability Assessment

The "classic" OSUnserialize format is an older serialization format predating the
XML-based `OSUnserializeXML`. It is called through:
- `OSUnserialize(const char *buffer, OSString **errorString)`
- Used in some boot-time property parsing paths
- Potentially reachable through IORegistry property injection
- **Further investigation needed** to determine if any sandbox-reachable IOKit
  external method passes user data through this parser

The xnu source comment says "this code should really be removed" — the XML format
is now preferred. But the code is still present and compiled into the kernel.

## Comparison with Previous Findings

| # | Bug | Type | Write? | Kernel Fixed? |
|---|-----|------|--------|---------------|
| 001 | getTag() OOB read | heap-buffer-overflow | READ | Yes (NUL check) |
| 002 | base64 `acc <<= 6` | integer overflow (UB) | No direct | No |
| **003** | **realloc data overflow** | **heap-buffer-overflow** | **WRITE** | **No** |

This is the most severe finding: a WRITE overflow with attacker-controlled content
and length, in code that has never been patched.

## Reproduction

Build and run `osunserialize_classic_realloc_test.c`:
```bash
/opt/homebrew/opt/llvm/bin/clang -g -O1 -fsanitize=address -DNDEBUG \
  -o osunserialize_classic_realloc_test osunserialize_classic_realloc_test.c
./osunserialize_classic_realloc_test
```

## Files

- `osunserialize_classic_realloc_test.c` — Standalone reproduction
- `xnu/libkern/c++/OSUnserialize.y` — Kernel source (Apple open-source)
- `xnu/libkern/c++/OSUnserialize.cpp` — Generated parser
