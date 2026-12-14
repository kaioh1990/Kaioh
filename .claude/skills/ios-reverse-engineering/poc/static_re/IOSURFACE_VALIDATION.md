# IOSurface Validation Path Analysis

## Summary

IOSurface's `parse_properties` validates user-supplied surface parameters using
32-bit arithmetic for consistency checks but 64-bit arithmetic for allocation.
This creates a gap: values that pass validation can overflow when consumed by
drivers that use 32-bit pointer arithmetic.

## IOSurface __TEXT_EXEC Multiply Instruction Census

| Type | Count | Purpose |
|------|-------|---------|
| True 32-bit MUL (W-register) | 6 | Consistency checks + 2 unchecked |
| 64-bit MUL (X-register) | 16 | Safe arithmetic |
| UMULL (widening) | 11 | Overflow-safe allocation |
| UMULH (high-bits check) | ~12 | Overflow detection |

## Validation Path (parse_properties)

Four 32-bit MULs with CMP in `parse_properties` area:

1. `0xfffffe000b00be9c`: MUL W11, W10, W9 → CMP X8, X11 → B.ne error
2. `0xfffffe000b00c104`: MUL W9, W10, W9 → (load) → MUL → CMP → B.cc error  
3. `0xfffffe000b00c10c`: MUL W9, W9, W10 → CMP X9, X8 → B.cc error
4. `0xfffffe000b00c1ac`: MUL W12, W11, W10 → CMP X11, X12 → B.cc error

**Pattern**: Computes `width * bytesPerElement` (32-bit) and compares to
user-supplied `bytesPerRow`. Since both sides are 32-bit, the check is
internally consistent but does NOT prevent large values that would overflow
when multiplied by tile dimensions.

## Allocation Path (safe)

The allocation size computation uses UMULL (widening multiply) and UMULH
(high-bits overflow check). Example at `0xfffffe000b00b4ac`:
```
UMULH X8, X8, ...    ; get high bits
UMULH X10, X10, ...  ; get high bits  
MUL   X10, X10, ...  ; get low bits (after UMULH check)
MUL   X8, X8, ...    ; get low bits (after UMULH check)
```
This means the kernel allocates the correct buffer size.

## Completely Unchecked MULs (IOSurface internal)

Two 32-bit MULs at `0xfffffe000b013eb4` and `0xfffffe000b013ec4` in function
`0xfffffe000b013d20` (2172 bytes) have NO overflow check of any kind:

```
LDR W8, [SP, #64]        ; load dimension from stack
LDR X9, [X9, #2840]      ; load from global/vtable
LDR W9, [X9, #0]         ; dereference
MUL W8, W9, W8            ; *** NO CHECK ***
LDR W10, [SP, #16]       ; load another dimension
LDR W11, [SP, #112]      ; load another dimension  
ADD W10, W11, W10         ; sum two dimensions
MUL W9, W10, W9           ; *** NO CHECK ***
STP W8, W9, [SP, #...]   ; store both results
```

This function is in the IOSurface kext itself, not a consumer. Its purpose
and reachability need further investigation.

## Exploitability Assessment

The gap between validation (32-bit consistency) and consumption (32-bit
pointer arithmetic in AppleJPEGDriver) means:

1. User creates IOSurface with large bytesPerRow (e.g., 0x10000)
2. parse_properties validates: width * bpe matches bytesPerRow (32-bit OK)
3. Allocation uses UMULL: correct large buffer allocated
4. AppleJPEGDriver computes: bytesPerRow * tileDim with MUL(32)
5. If product > 2^32, the offset wraps to a small value
6. DMA hardware writes to base + small_offset instead of base + correct_offset

**Result**: DMA write to wrong location within (or potentially before) the buffer.

## Next Steps

- Determine exact values of bytesPerRow and tileDim that trigger overflow
- Identify function at 0xfffffe000b013d20 and whether it's reachable
- Trace whether the DMA offset corruption leads to OOB write or just in-buffer confusion
- Build PoC that creates oversized IOSurface and triggers JPEG decode
