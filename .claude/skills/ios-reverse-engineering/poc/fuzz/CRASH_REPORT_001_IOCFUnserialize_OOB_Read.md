# IOCFUnserialize Heap Buffer Overflow — OOB Read in getTag()

**Date**: 2026-12-11
**Severity**: Medium-High (kernel heap info leak / potential code execution primitive)
**Component**: IOCFUnserialize (IOKitUser / xnu)
**Function**: `getTag()` in `IOCFUnserialize.yacc`
**Bug class**: CWE-125 (Out-of-bounds Read)

## Summary

A heap-buffer-overflow (out-of-bounds read) exists in Apple's
`IOCFUnserialize` XML parser, specifically in the `getTag()` function's
attribute-value parsing loop. The bug is triggered when a NUL byte (`\x00`)
appears inside an XML attribute value, causing the parser to read past the
end of the allocated buffer.

## Minimum Reproduction

4 bytes: `<n="`  (hex: `3c 6e 3d 22`)

Additional variants (all trigger the same root cause):
- 5 bytes: `<n=">`
- 6 bytes: `<in=">`
- 9 bytes: `<ine="\x00r>`
- 39 bytes: `<integer size="32\x00>4294967295</i[teger>`

## Root Cause

In `IOCFUnserialize.yacc`, the `getTag()` function parses XML attribute
values with this loop (approximately line 374):

```c
while (c != '"') {
    values[*attributeCount][length++] = c;
    if (length >= (TAG_MAX_LENGTH - 1)) return TAG_BAD;
    c = nextChar();
}
```

The loop termination condition checks only for the closing double-quote
character (`"`). It does **not** check for:
1. NUL byte (`\0`) — end of C string
2. End of the parse buffer (`parseBufferIndex >= parseBufferLength`)
3. Any other sentinel indicating buffer exhaustion

When the input contains `="` followed by a NUL byte instead of a closing
`"`, `nextChar()` advances `parseBufferIndex` past the allocated region.
Each subsequent `currentChar()` / `nextChar()` reads one byte beyond the
allocation, producing a classic heap OOB read.

## ASan Report

```
==98595==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x604000076c38
  at pc 0x000104e49da4 bp 0x00016afc5490 sp 0x00016afc5488
READ of size 1 at 0x604000076c38 thread T0
    #0 getTag (IOCFUnserialize.yacc)
    #1 IOCFUnserializelex (IOCFUnserialize.yacc:613)
    #2 IOCFUnserializeparse (IOCFUnserialize.temp:1362)
    #3 IOCFUnserialize (IOCFUnserialize.yacc:1077)

0x604000076c38 is located 0 bytes after 40-byte region
  [0x604000076c10, 0x604000076c38)
```

## Kernel Impact Assessment

`IOCFUnserialize` is the userspace counterpart of `OSUnserializeXML` in the
XNU kernel. Both share the same Bison grammar and the same `getTag()`
implementation. The kernel version is called whenever an IOKit driver
deserializes a property dictionary from userspace, including:

- **IOSurface**: `set_value` / `get_value` external methods (selectors 9, 10, 11, 26)
- **IORegistry**: property setting paths
- **Any IOKit driver** accepting serialized XML properties

If the same NUL-byte-in-attribute bug exists in the kernel's
`OSUnserializeXML`, it would be a **kernel heap OOB read** reachable from
any sandboxed app that can open an IOSurface (which is all of them on iOS).

**Potential exploitation**:
- **Info leak**: The OOB read reveals adjacent heap contents, which could
  leak kernel pointers (defeating KASLR) or sensitive data.
- **Controlled read primitive**: By spraying the kernel heap to control what
  sits adjacent to the parse buffer, an attacker could read arbitrary kernel
  memory at a controlled offset.

## Verification Steps

1. Built white-box fuzzer compiling Apple's open-source `IOCFUnserialize.tab.c`
   directly with ASan + UBSan + libFuzzer coverage instrumentation
2. Fuzzer found crash after ~2000 iterations (seconds)
3. Minimized with `libFuzzer -minimize_crash=1` down to 4-byte input
4. Confirmed root cause in source: missing NUL/EOF check in attribute-value loop

## Files

- `crash-e56369c16f6efe13a5a737d8ca08505350c668e6` — original 39-byte crash input
- `minimized-from-e2a640a91412914b16a4e6e45dc99c51daf5819e` — 4-byte minimal input
- `iocf_unserialize_whitebox.c` — fuzzer harness
- Source: `IOCFUnserialize.yacc` from apple-oss-distributions/IOKitUser

## Suggested Fix

The attribute-value loop in `getTag()` should check for NUL and buffer end:

```c
while (c != '"' && c != 0) {  // add NUL check
    values[*attributeCount][length++] = c;
    if (length >= (TAG_MAX_LENGTH - 1)) return TAG_BAD;
    c = nextChar();
}
if (c != '"') return TAG_BAD;  // reached NUL/EOF without closing quote
```

## Kernel Cross-Reference (2026-12-11)

Checked `xnu` open-source (`apple-oss-distributions/xnu`):
- `libkern/c++/OSUnserializeXML.y:587` — same `while (c != '"')` loop, BUT
  the kernel version **adds a NUL check** after `nextChar()`:
  ```c
  c = nextChar();
  if (!c) {
      return TAG_BAD;
  }
  ```
- `iokit/System/OSUnserializeXMLSharedImplementation.h:2198` — same fix present.

The kernel copy was patched at some point. The userspace `IOCFUnserialize`
in the open-source `IOKitUser` was **not** patched — the fix is missing.

Tested the **shipped macOS Sequoia dylib**: the system `IOCFUnserialize`
returns a syntax error on our crash input rather than crashing, confirming
the shipped binary includes the fix even though the open source doesn't.

**Conclusion**: The bug exists in the open-source IOKitUser code but the
shipped binary on current macOS/iOS appears patched. Older versions (pre-fix)
may still be vulnerable. The fuzzer infrastructure and methodology are
validated — continuing to fuzz for new bugs.

## Next Steps

1. Continue fuzzing with the validated white-box harness to find NEW bugs
   that are present in the shipped binary (not just the open-source code)
2. Add the system dylib as a second fuzzing target to confirm crashes
   reproduce against the actual shipped code
3. Extend to IOSurface property handling paths and other IOKit parsers
4. Investigate whether the open-source IOKitUser code has other unfixed
   divergences from the shipped binary
