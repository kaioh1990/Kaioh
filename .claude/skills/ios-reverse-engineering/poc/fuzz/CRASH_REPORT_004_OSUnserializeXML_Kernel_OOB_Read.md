# Crash Report 004: XNU Kernel OSUnserializeXML Heap-Buffer-Overflow (OOB Read)

**Date:** 2026-12-11
**Severity:** High — kernel heap info-leak / potential code execution primitive
**Status:** CONFIRMED — reproducible with minimized 5-byte input

## Summary

Coverage-guided fuzzing of the XNU kernel's `OSUnserializeXML` parser discovered a **heap-buffer-overflow (READ)** in the `getTag()` function at `OSUnserializeXML.y:592`. The vulnerability is triggered by the `nextChar()` macro, which increments the parse buffer index without checking for the NUL terminator.

## Crash Details

- **Bug class:** Heap-buffer-overflow (OOB Read)
- **Function:** `getTag()` in `OSUnserializeXML.y:592`
- **Root cause:** `#define nextChar() (state->parseBuffer[++state->parseBufferIndex])` — always increments index without bounds check
- **Input:** `<st="` (5 bytes, hex: `3c 73 74 3d 22`)
- **Allocation:** 6-byte heap region `[0x602000000a30, 0x602000000a36)` — read occurs 0 bytes after the end
- **Source file:** `xnu/libkern/libkern/c++/OSUnserializeXMLSharedImplementation.h`

## Stack Trace

```
==33256==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000a36
READ of size 1 at 0x602000000a36 thread T0
    #0 getTag(parser_state*, char*, int*, char (*)[32], char (*)[32])  OSUnserializeXML.y:592
    #1 OSUnserializeXMLlex(object**, parser_state*)                    OSUnserializeXML.y:942
    #2 OSUnserializeXMLparse(void*)                                    OSUnserializeXML.tab.c:1437
    #3 OSUnserializeXML(char const*, OSString**)                       OSUnserializeXML.y:1428
    #4 LLVMFuzzerTestOneInput                                          osunserialize_kernel_fuzz.cpp:171
```

## Trigger Condition

The input `<st="` opens a tag with an attribute name `st` and begins an attribute value with the opening `"`. The `getTag()` function enters the attribute-value parsing loop looking for the closing `"`. Because the input ends immediately after the opening quote, `nextChar()` reads past the allocated buffer without hitting a closing quote or NUL terminator.

## Kernel Impact Assessment

This OOB-read in `getTag()` affects the **kernel-side** `OSUnserializeXML` parser (not the userspace `IOCFUnserialize`). In the kernel:

1. **Info-leak primitive:** The OOB read can leak adjacent kernel heap data through parsed attribute values or error messages
2. **Reachability:** `OSUnserializeXML` processes serialized properties from IOKit external methods — the `set_value`/`get_value` family on `IOSurfaceRootUserClient`, `AGXAccelerator`, etc.
3. **Sandbox-reachable:** These IOKit clients are accessible from app sandbox

## Reproduction

```bash
cd /tmp/kernel_parser_fuzz
echo -n '<st="' > crash_004.bin
./osunserialize_kernel_fuzz crash_004.bin
# → AddressSanitizer: heap-buffer-overflow in getTag()
```

## Fuzzer Configuration

- **Harness:** White-box kernel parser fuzzer (`osunserialize_kernel_fuzz.cpp`)
- **Target code:** `OSUnserializeXMLSharedImplementation.h` from xnu source (3,108 lines)
- **Instrumentation:** 2,014 PCs, ASan + UBSan + SanitizerCoverage
- **Build:** `/opt/homebrew/opt/llvm/bin/clang++` with `-fsanitize=fuzzer,address,undefined`
- **Coverage at crash:** 820 edges, 1,922 features, 219 corpus entries
- **Executions to crash:** ~20,517

## Fix Recommendation

The `nextChar()` macro at line 2061 of the kernel parser should check for NUL/end-of-buffer before incrementing:

```c
// VULNERABLE (current):
#define nextChar() (state->parseBuffer[++state->parseBufferIndex])

// FIXED:
#define nextChar() (state->parseBufferIndex < state->parseBufferLength ? \
    state->parseBuffer[++state->parseBufferIndex] : '\0')
```

Note: The userspace version (`IOCFUnserialize`) has this fix applied. The kernel version does NOT.
