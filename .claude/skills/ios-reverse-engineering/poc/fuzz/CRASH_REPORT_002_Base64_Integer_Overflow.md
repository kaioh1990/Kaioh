# IOCFUnserialize / OSUnserializeXML Integer Overflow in Base64 Decoder

**Date**: 2026-12-11
**Severity**: High (kernel-reachable signed integer overflow → undefined behavior)
**Component**: IOCFUnserialize (IOKitUser) / OSUnserializeXML (xnu kernel)
**Function**: `getStringData()` base64 decoding path
**Bug class**: CWE-190 (Integer Overflow) / CWE-758 (Undefined Behavior)

## Summary

A signed integer overflow exists in the base64 decoding path of both Apple's
userspace `IOCFUnserialize` and the xnu kernel's `OSUnserializeXML`. The
accumulator variable `acc` (a signed `int`) is left-shifted by 6 for each
base64 character but is never bounds-checked. After enough characters, `acc`
exceeds `INT_MAX` (2^31 − 1), producing **signed integer overflow**, which is
**undefined behavior** in C.

Unlike the OOB-read bug in `getTag()` (see CRASH_REPORT_001), the kernel
version of this bug is **NOT patched** in the open-source xnu tree.

## Minimum Reproduction

```xml
<data>///////////////////////////////////////////////</data>
```

47 `/` characters (base64 value 63 = 0x3F). The `/` chars accumulate in `acc`
via `acc <<= 6; acc += 63` across group boundaries. After ~5 four-byte groups,
`acc` exceeds `INT_MAX`.

## Root Cause

In `IOCFUnserialize.yacc` (line ~555–575, userspace) and `OSUnserializeXML.y`
(lines 821–822, kernel), the base64 decoder accumulates character values into
a signed `int`:

```c
cntr++;
acc <<= 6;                              // line 563 (userspace) / 821 (kernel)
acc += __CFPLDataDecodeTable[c];         // line 564 (userspace) / 822 (kernel)
if (0 == (cntr & 0x3)) {
    // emit 3 decoded bytes, but acc is NOT reset to 0
    tmpbuf[tmpbufpos++] = (acc >> 16) & 0xff;
    if (numeq < 2)
        tmpbuf[tmpbufpos++] = (acc >> 8) & 0xff;
    if (numeq < 1)
        tmpbuf[tmpbufpos++] = acc & 0xff;
}
```

The critical issue: `acc` is **never reset to zero** after emitting a 3-byte
group. It accumulates indefinitely. After the 4-byte group emit, the high bits
of `acc` remain and keep growing through subsequent groups.

For a stream of `/` (value 63 = 0x3F), the accumulator evolves:

| Char # | Operation          | `acc` value      | Hex          |
|--------|--------------------|------------------|--------------|
| 1      | 0 << 6 + 63        | 63               | 0x3F         |
| 2      | 63 << 6 + 63       | 4,095            | 0xFFF        |
| 3      | 4095 << 6 + 63     | 262,143          | 0x3FFFF      |
| 4      | 262143 << 6 + 63   | 16,777,215       | 0xFFFFFF     |
|        | *emit 3 bytes*     | (acc NOT reset)  |              |
| 5      | 16777215 << 6 + 63 | 1,073,741,887    | 0x3FFFFF3F   |
| ...    | ...                | > INT_MAX        | **OVERFLOW** |

By character ~9–10, `acc` exceeds `INT_MAX` (2,147,483,647). The left shift
of a signed integer past the sign bit is **undefined behavior** per C11 §6.5.7.

## UBSan Report

```
IOCFUnserialize.yacc:563:13: runtime error: left shift of 1073741823 by 6
places cannot be represented in type 'int'
```

Followed immediately by ASan detecting a heap-buffer-overflow (the OOB read
from the same input's other malformed content):

```
==2653==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x60300000ba26
at pc 0x00010202dda4
```

## Kernel Impact Assessment

This bug is present in **both** codebases:

| Location                           | File / Line                      | Status      |
|------------------------------------|----------------------------------|-------------|
| Userspace (IOKitUser open-source)  | `IOCFUnserialize.yacc:563`       | VULNERABLE  |
| Kernel (xnu open-source)           | `OSUnserializeXML.y:821`         | VULNERABLE  |
| Shipped macOS Sequoia dylib        | System `IOCFUnserialize`         | Wraps silently (no crash without sanitizer) |

The kernel's `OSUnserializeXML` is called whenever an IOKit driver deserializes
property data from userspace. Any `<data>` tag with a base64 payload passes
through this exact code path. Reachable from sandboxed apps via:

- **IOSurface** `set_value` (selector 9) — accepts serialized XML properties
- **IORegistry** property setting — any kext accepting XML-encoded data
- **Any IOKit external method** that deserializes `OSDictionary` from userspace

### Why This Matters

1. **Undefined behavior in kernel context**: The C compiler is permitted to
   assume signed overflow never occurs and may optimize accordingly. This can
   produce surprising codegen — dead code elimination of safety checks, loop
   miscompilation, or wild pointer arithmetic — depending on compiler version
   and optimization level.

2. **Corrupted output bytes**: The overflowed `acc` feeds directly into buffer
   writes (`tmpbuf[tmpbufpos++] = (acc >> 16) & 0xff`). While the `& 0xff`
   masks the final byte, the intermediate shifts on an overflowed value are
   themselves undefined, so the written bytes are unpredictable.

3. **Potential heap corruption vector**: If compiler UB causes `tmpbufpos` or
   the realloc size calculation to miscompute, the subsequent writes could
   land outside the allocated `tmpbuf`, turning this into a **kernel heap
   write primitive**.

## Shipped Binary Behavior

Tested against the system `IOCFUnserialize` on macOS Sequoia (shipped dylib):

```
$ ./test_base64_overflow
Testing: <data>///////////////////////////////////////////////</data>
Result: parsed OK (type 20)
```

The shipped binary **does not crash** — the overflow wraps silently on arm64
(which uses wrapping arithmetic for shifts in practice). However, this is
still undefined behavior that a future compiler version or LTO pass could
exploit for unexpected optimizations.

## Fuzzer Discovery Details

- **Fuzzer**: `iocf_unserialize_whitebox` (libFuzzer + ASan + UBSan)
- **Instrumented PCs**: 1,756 (white-box, Apple source compiled directly)
- **Coverage at discovery**: 961 edges, 4,774 features, 416 corpus entries
- **Total crashes**: 126+ (many are the OOB-read from CRASH_REPORT_001; the
  integer overflow fires alongside those crashes)
- **Representative crash sample**: `crash-7cdfe93b1b547529ebea3976952f6817f4b304ed`
  (959 bytes, contains `<data>/////...` prefix)

## Files

- `crash-7cdfe93b1b547529ebea3976952f6817f4b304ed` — 959-byte crash input with `<data>` trigger
- `test_base64_overflow.c` — standalone PoC for system binary testing
- `iocf_unserialize_whitebox.c` — fuzzer harness
- Source: `IOCFUnserialize.yacc` from apple-oss-distributions/IOKitUser
- Kernel: `OSUnserializeXML.y` from apple-oss-distributions/xnu

## Suggested Fix

Reset `acc` to zero after emitting each 3-byte group, or use an `unsigned int`
(or `uint32_t`) to avoid signed overflow UB:

```c
// Option A: reset accumulator (matches base64 spec — acc is a sliding window)
if (0 == (cntr & 0x3)) {
    tmpbuf[tmpbufpos++] = (acc >> 16) & 0xff;
    if (numeq < 2) tmpbuf[tmpbufpos++] = (acc >> 8) & 0xff;
    if (numeq < 1) tmpbuf[tmpbufpos++] = acc & 0xff;
    acc = 0;  // ← ADD THIS
}

// Option B: change acc to unsigned (avoids UB, keeps wrapping behavior)
unsigned int acc = 0;
```

Option A is more correct — `acc` is logically a 24-bit sliding window that
should reset each group. Option B is a minimal fix that eliminates the UB
while preserving the existing (wrapping) behavior.

Both fixes should be applied to:
1. `IOKitUser/IOCFUnserialize.yacc` (userspace)
2. `xnu/libkern/c++/OSUnserializeXML.y` (kernel)
3. `xnu/iokit/System/OSUnserializeXMLSharedImplementation.h` (shared impl)

## Next Steps

1. Craft a targeted fuzzer for the base64 path specifically — seed with long
   `<data>` payloads containing valid and near-valid base64
2. Investigate whether the integer overflow can be chained with heap layout
   manipulation to produce a write primitive in the kernel
3. Test on actual iOS device via the AVEResearch app's IOSurface path
4. Check if `-fwrapv` is used in the xnu kernel build (which would make the
   wrapping defined behavior, reducing severity)
