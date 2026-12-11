# Crash Report #005: OSUnserializeXML getTag() Heap OOB Read

## Summary

**Type**: Heap-buffer-overflow (Out-of-Bounds Read)
**Location**: `getTag()` in `OSUnserializeXML.y:592`
**Severity**: Medium — kernel information leak, potential for KASLR defeat
**Status**: CONFIRMED — reproducible with two distinct minimal inputs
**Discovery Method**: Coverage-guided fuzzing with libFuzzer + ASan + UBSan on XNU kernel source

## Vulnerability Details

The `getTag()` function in XNU's `OSUnserializeXML.y` reads past the end of the heap-allocated input buffer when parsing malformed XML attribute syntax. The parser's character-by-character scanning loop does not check bounds against the buffer size, allowing reads of adjacent heap data.

### Root Cause

In `getTag()` at line 592, the parser scans characters looking for attribute delimiters (quotes, `>`, whitespace) but does not verify it hasn't exceeded the allocated buffer before each read. When the input ends mid-attribute (e.g., after `="` with no closing quote), the loop continues reading past the buffer.

### Attack Surface

`OSUnserializeXML` is called from multiple kernel paths:
- IOKit registry property deserialization
- Boot arguments parsing
- Kext info dictionary parsing

While the binary serialization path (`OSUnserializeBinary`) is the primary sandbox-reachable interface, XML parsing may be reachable through:
- IOKit matching dictionaries in some configurations
- Kext loading paths (requires elevated privileges)
- Boot-arg manipulation (requires physical access or prior compromise)

## Reproduction

### Crash Input #1 (4 bytes — MINIMAL)
```
<z="
```
Hex: `3c 7a 3d 22`

### Crash Input #2 (15 bytes — variant)
```
<nnnnnnnn=    "
```
Hex: `3c 6e 6e 6e 6e 6e 6e 6e 6e 3d 20 20 20 20 22`

### ASan Backtrace
```
==23310==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000a35
READ of size 1 at 0x602000000a35 thread T0
    #0 getTag(parser_state*, ...) OSUnserializeXML.y:592
    #1 OSUnserializeXMLlex(...)   OSUnserializeXML.y:942
    #2 OSUnserializeXMLparse(...)  OSUnserializeXML.tab.c:1437
    #3 OSUnserializeXML(...)       OSUnserializeXML.y:1428
```

0x602000000a35 is located **0 bytes after** a 5-byte heap region — the read is exactly one byte past the allocation.

## Fuzzer Configuration

- **Compiler**: LLVM 23 (Homebrew) with `-fsanitize=fuzzer,address,undefined`
- **Source**: XNU kernel `OSUnserializeXML.y` compiled as userspace harness on arm64e (M1 Max)
- **Coverage**: 2,014 PCs instrumented, ~1,200 PCs reached (49% coverage)
- **Time to crash**: Found within first few seconds of fuzzing from seed corpus

## Relationship to Previous Findings

This is the same underlying vulnerability as Crash Report #004 (`CRASH_REPORT_004_OSUnserializeXML_Kernel_OOB_Read.md`), now confirmed with:
1. White-box source-level fuzzing (not black-box)
2. Two distinct minimal reproducers
3. Exact line-level attribution in XNU source
4. ASan proving it's a true 1-byte OOB read, not a false positive

## Suggested Fix

Add bounds checking in `getTag()` before each character read:
```c
// Before line 592 in the scanning loop:
if (parseBufferIndex >= parseBufferSize) {
    return TAG_BAD;
}
```

## Date

December 11, 2026
