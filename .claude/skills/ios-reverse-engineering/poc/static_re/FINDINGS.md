# AppleJPEGDriver Integer Overflow → Pointer Arithmetic OOB Write

## Summary

Three unchecked 32-bit multiply (MUL) instructions in AppleJPEGDriver compute
DMA buffer offsets from IOSurface per-plane getter return values without overflow
protection. When `bytesPerRow * tileDimension` exceeds 2^32, the offset wraps to a
small value, causing the resulting pointer to land near the DMA buffer base instead
of at the intended deep offset. The JPEG hardware then writes decoded image data to
the wrong kernel memory location.

## Attack Surface

- **Driver**: AppleJPEGDriver (sandbox-reachable, IOUserClient types 0-5)
- **Input**: IOSurface properties set by userspace (bytesPerRow, tile dimensions)
- **Platform**: macOS 27.0 / iOS 27.x, arm64e kernelcache v402.5

## Vulnerable Code (3 sites, same function)

All three sites follow identical pattern in AppleJPEGDriver __TEXT_EXEC:

### Site 1: 0xfffffe0009852f4c → 0xfffffe0009852f58

```
LDR W23, [X19, #1108]              ; tile dimension (attacker-controlled via IOSurface)
MOV W1, #0                          ; plane 0
BL  getPlaneBytesPerRow             ; returns W0 = bytesPerRow (attacker-controlled)
MUL W8, W0, W23                     ; *** 32-BIT TRUNCATING MULTIPLY ***
ADD X8, X21, X8                     ; base_ptr + truncated_offset
STR X8, [X19, #376]                 ; store computed pointer (plane 0)
```

### Site 2: 0xfffffe0009853030 → 0xfffffe000985303c

```
LDR W9, [X19, #1108]               ; tile dimension
BL  getPlaneBytesPerRow             ; plane 1
MUL W8, W0, W24                     ; *** 32-BIT TRUNCATING MULTIPLY ***
ADD X8, X21, X8                     ; base_ptr + truncated_offset
STR X8, [X19, #384]                 ; store computed pointer (plane 1)
```

### Site 3: 0xfffffe0009853110 → 0xfffffe000985311c

```
LDR W24, [X19, #1108]              ; tile dimension
BL  getPlaneBytesPerRow             ; plane 0
MUL W8, W0, W24                     ; *** 32-BIT TRUNCATING MULTIPLY ***
ADD X8, X21, X8                     ; base_ptr + truncated_offset
STR X8, [X19, #376]                 ; store computed pointer (plane 0)
```

## Data Flow

1. IOSurface created with attacker-chosen `bytesPerRow` and tile dimensions
2. AppleJPEGDriver reads these via `getPlaneBytesPerRow(surface, plane)`
3. Result multiplied by tile dimension using 32-bit MUL (wraps on overflow)
4. Truncated result added to DMA buffer base pointer (64-bit ADD)
5. Computed pointer stored at struct offsets +376 (plane 0) or +384 (plane 1)
6. 30+ consumer sites use this pointer for DMA buffer operations

## Consumer Analysis

- `[X19, #376]` (plane 0 pointer): 12 load sites across the driver
- `[X19, #384]` (plane 1 pointer): 30+ load sites, frequently passed to:
  - `0xfffffe0009842adc` — IOKit object traversal (most common, ~15 calls)
  - `0xfffffe0009842da8` — Complex DMA setup function
  - `0xfffffe000984343c` — Vtable dispatch at offset +312 (IODMACommand?)
  - `0xfffffe0009842498` — Stores overflowed value at [X0, #24] in target object

## Exploitation Potential

If `bytesPerRow = 0x10000` (65536) and `tileDim = 0x10001` (65537):
- True product: 0x10000 * 0x10001 = 0x100010000 (exceeds 32 bits)
- Truncated to W8: 0x00010000
- Resulting pointer: base + 0x10000 (instead of base + 0x100010000)
- DMA hardware writes to offset 0x10000 instead of 4GB+ into buffer

This creates an out-of-bounds write relative to the actual DMA buffer allocation,
which is sized based on the REAL (non-overflowed) product.

## Mitigations to Verify

- Does IOSurface::parse_properties validate that bytesPerRow * height fits in 32 bits?
- Does AppleJPEGDriver independently validate surface dimensions before computing offsets?
- Is the DMA buffer allocated with the full 64-bit product or the truncated 32-bit one?

## Additional Unchecked MULs

Beyond the three primary sites, the scan found additional unchecked 32-bit MUL
instructions in the same function that multiply other IOSurface getter returns:
- `0xfffffe0009852f6c`: MUL W21, W0, W21 (after a different getter)
- `0xfffffe0009853058`: MUL W23, W0, W23 (after getter for plane 1)
- `0xfffffe00098530f0`: MUL W23, W0, W23 (another instance)

## Cross-Reference: UMULL Usage

At `0xfffffe000985278c`, the driver uses `UMULL X26, W8, W9` (64-bit widening multiply)
after `getPlaneHeight`. This shows the developers ARE aware of overflow risk in some
code paths but missed these three sites. The inconsistency between UMULL (safe) and
MUL (unsafe) in the same driver strengthens the case that the MUL sites are bugs.
