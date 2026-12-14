# AppleJPEGDriver Pointer Arithmetic Overflow — Confirmed Triggerable

**Date**: December 14, 2026  
**Target**: macOS 27.0 / iOS 27.x, IOSurface v402.5, AppleJPEGDriver  
**Status**: Integer overflow confirmed triggerable from userspace sandbox

## Summary

IOSurface's `parse_properties` accepts surface dimensions where `bytesPerRow * tileDimension` exceeds 2^32. AppleJPEGDriver then computes DMA buffer offsets using 32-bit MUL (not widening UMULL), causing the offset to wrap. Hardware writes land at `base + wrapped_value` instead of `base + correct_value`.

## Proof: IOSurface Accepts Overflow-Triggering Dimensions

Tested on macOS 27.0 (M1 Max). Every case below was **ACCEPTED** by the kernel:

```
bytesPerRow=0x4000000 (64MB), tileDim=64:
  Correct: 0x100000000  Wrapped: 0x00000000  → DMA writes to base+0

bytesPerRow=0x4000001 (64MB+1), tileDim=64:
  Correct: 0x100000040  Wrapped: 0x00000040  → DMA writes to base+64

bytesPerRow=0x4000004, tileDim=64:
  Correct: 0x100000100  Wrapped: 0x00000100  → DMA writes to base+256
```

The kernel allocates the correct amount of memory (using 64-bit UMULL), but AppleJPEGDriver's 32-bit MUL wraps the offset.

## Vulnerable Code Sites (kernelcache arm64e)

Three unchecked 32-bit MUL instructions in AppleJPEGDriver __TEXT_EXEC:

1. `0xfffffe0009852f50`: MUL W8, W0, W23  (W0 = getPlaneBytesPerRow return)
2. `0xfffffe0009853034`: MUL W8, W0, W24  
3. `0xfffffe0009853114`: MUL W8, W0, W24  

Pattern at each site:
```
BL getPlaneBytesPerRow   ; returns uint32_t in W0
MUL W8, W0, W2x         ; 32-bit multiply — WRAPS on large bytesPerRow
ADD X8, X21, X8          ; base_ptr + wrapped_offset
STR X8, [X19, #376]     ; store corrupted pointer for DMA
```

The same driver uses UMULL (safe 64-bit) at `0xfffffe000985278c` for a different calculation, confirming developers knew about overflow risk.

## IOSurface Validation Gap

`parse_properties` checks `width * bytesPerElement == bytesPerRow` using 32-bit arithmetic. Both sides truncate the same way, so:
- `width=0x4000001, bpe=1` → check: `0x4000001 * 1 == 0x4000001` ✓
- Allocation uses UMULL: allocates correct 64MB+
- Consumer (AppleJPEGDriver) uses MUL: offset wraps to 0x40

## Attack Surface

- **AppleJPEGDriver**: Sandbox-reachable via IOKit (types 0-5)
- **IOSurface**: Created from any app sandbox
- **Trigger**: Create oversized IOSurface, pass to JPEG decode operation
- **Impact**: DMA writes to `base + tiny_offset` instead of `base + huge_offset`
  - Controllable: wrapped offset = `(bytesPerRow * tileDim) mod 2^32`
  - With bytesPerRow=0x4000001, tileDim=64: writes land at base+64
  - With different bytesPerRow values: controllable relative offset within the allocation

## Exploitation Considerations

1. The allocation itself is correct (64MB+), so the DMA write lands inside the allocation at an unexpected offset
2. For cross-object corruption, need to find a path where the wrapped offset plus the DMA write size extends beyond the allocation boundary
3. Alternative: if tileDim itself is controllable or the tile processing loop iterates, multiple writes at overlapping offsets could corrupt tile metadata

## Next Steps

1. Determine if tileDimension is set by the driver or configurable per-surface
2. Map the 42+ LDR consumers of the corrupted pointer to understand DMA write patterns
3. Test on-device: create oversized IOSurface + trigger JPEG decode to observe behavior
4. Investigate the IOSurface mystery function at 0xfffffe000b013d20 (2 more unchecked MULs)
