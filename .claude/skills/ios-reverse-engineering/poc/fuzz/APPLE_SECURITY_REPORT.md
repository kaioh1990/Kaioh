# Apple Security Bounty Report: IOSurface Kernel Heap Underallocation via 32-bit Integer Overflow

**Reporter:** Security Researcher  
**Date:** December 2026  
**Affected:** iOS 27.0.1, iOS 27.1, macOS 27.0 (all tested)  
**Component:** IOSurface.kext (`com.apple.iokit.IOSurface` v402.5)  
**Impact:** Kernel heap underallocation reachable from app sandbox  
**Severity:** High  

---

## Summary

A 32-bit integer overflow in `IOSurface::init` (the surface creation parser) allows a sandboxed application to create an IOSurface with metadata declaring a compression footprint far larger than the actual kernel heap allocation. The overflow occurs because two multiplications in the compressed tile validation path use 32-bit `mul` instructions without overflow checks, while every other multiplication in the same function uses 64-bit `umulh` + `cbnz` overflow verification.

## Root Cause

### Location

`IOSurface::init` → `parse_properties` at kext offset `+0xc100` to `+0xc118`  
(vmaddr `0xfffffe000b00c100` in extracted kext binary)

### Vulnerable Assembly

```asm
; x8 = IOSurfacePlaneDataRegionBytesPerSlice (user-supplied footprint, verified < 2^32)
; x27 = pointer to plane descriptor struct populated from user-controlled OSDictionary

0xc100: ldp  w9, w10, [x27, #0x14]   ; w9  = WidthInCompressedTiles
                                       ; w10 = HeightInCompressedTiles
0xc104: mul  w9, w10, w9              ; *** 32-BIT multiply — NO overflow check ***
0xc108: ldr  w10, [x27, #0x2c]        ; w10 = BytesPerTileData
0xc10c: mul  w9, w9, w10              ; *** 32-BIT multiply — NO overflow check ***
0xc110: cmp  x8, x9                   ; compare user footprint vs TRUNCATED product
0xc118: b.lo error                    ; reject only if footprint < truncated minimum
```

### Comparison to Correct Pattern

Every other multiplication in the same 5835-instruction function uses the safe pattern:

```asm
umull  x_result, w_a, w_b     ; 64-bit widening multiply
umulh  x_check, w_a, w_b      ; OR: lsr x_check, x_result, #32
cbnz   x_check, overflow_error ; reject if product exceeds 32 bits
```

The two `mul w9, ...` instructions at `+0xc104` and `+0xc10c` are the **only** multiplications in `parse_properties` that lack this overflow check.

### Gate Condition

The vulnerable path is reached when:
```asm
0xc0d0: cmp w8, #2                    ; w8 = IOSurfaceSliceCount
0xc0d4: b.lo skip_compression_validation
```

`IOSurfaceSliceCount >= 2` is freely settable by the caller.

## Triggering the Bug

### Property Key Mapping

| Plane Struct Offset | IOSurface Dictionary Key | Role |
|---------------------|--------------------------|------|
| `[x27, #0x14]` | `IOSurfacePlaneWidthInCompressedTiles` | Multiplied (32-bit, unchecked) |
| `[x27, #0x18]` | `IOSurfacePlaneHeightInCompressedTiles` | Multiplied (32-bit, unchecked) |
| `[x27, #0x2c]` | `IOSurfacePlaneBytesPerTileData` | Multiplied (32-bit, unchecked) |
| `[x27, #0x34]` | `IOSurfacePlaneDataRegionBytesPerSlice` | User-supplied footprint (stored) |
| `[x19, #0x3d0]` | `IOSurfaceSliceCount` | Gate condition (must be >= 2) |

### Overflow Arithmetic

When `WidthInCompressedTiles × HeightInCompressedTiles × BytesPerTileData > 2^32`, the 32-bit product wraps to a small value. The comparison `cmp x8, x9` then checks the user-supplied footprint against this truncated minimum — any footprint value >= the wrapped product passes validation.

**Example:** `65536 × 65537 × 1 = 4,295,032,832` (exceeds 2^32) → wraps to `65536` in 32-bit arithmetic. A footprint of 65536 passes the check, but the kernel stores tile metadata claiming ~4.3 billion bytes of tile data exist.

## Confirmed Test Results

Tested on macOS 27.0 / M1 Max via `IOSurfaceCreate()` with crafted properties dictionaries:

| Test | TilesW | TilesH | BPT | Footprint | 32-bit Product | 64-bit Product | Result |
|------|--------|--------|-----|-----------|----------------|----------------|--------|
| A | 65536 | 65537 | 1 | 65536 | 65536 | 4,295,032,832 | CREATED (allocSize=262144) |
| B | 0x10000 | 0x10000 | 1 | 1 | **0** (zero-wrap) | 4,294,967,296 | CREATED (allocSize=16384) |
| C | 1024 | 4194305 | 1 | 1024 | 1024 | 4,294,968,320 | CREATED (allocSize=16384) |
| Control | 64 | 64 | 1 | 4096 | 4096 | 4096 | CREATED (allocSize=16384) |

In each overflow case, the surface is created successfully with an allocation far smaller than the tile metadata implies.

## Impact Assessment

### What the bug gives an attacker

1. **Kernel heap metadata inconsistency:** The created IOSurface has its tile count fields (`WidthInCompressedTiles`, `HeightInCompressedTiles`) set to large values, while the actual backing allocation (`allocSize`) is small. Any kernel-side consumer that reads the tile dimensions to determine buffer bounds will compute a size orders of magnitude larger than the allocation.

2. **Sandbox-reachable:** IOSurfaceRootUserClient (type 0) is accessible from the app sandbox. The creation path is selector 0 (`s_create_surface`), which accepts a variable-size serialized OSDictionary containing the attacker-controlled tile dimensions.

3. **GPU/compositor consumption path:** When a compressed IOSurface is submitted for rendering (via CoreAnimation/WindowServer), GPU driver code reads the tile dimensions from the plane descriptor to set up DMA operations. With an undersized backing buffer, this can result in kernel heap out-of-bounds read/write via DMA.

### CRITICAL: Unbounded memoryUsed write via private SPI (NEW — Dec 2026)

**The private SPI `IOSurfaceSetCompressedTileDataRegionMemoryUsedOfPlane` writes the kernel's per-plane `memoryUsed` field with NO bounds check against `allocSize`.**

This is confirmed through:
1. The kernel external method selector 31 (`s_set_cmp_tile_data_used_of_plane`) — static RE shows direct store with no validation
2. The userspace private SPI found via `dlsym`: `IOSurfaceSetCompressedTileDataRegionMemoryUsedOfPlane` at framework offset `0x1a148a070`
3. The corresponding getter `IOSurfaceGetCompressedTileDataRegionMemoryUsedOfPlane` at `0x1a148a090`

**Key requirement:** The surface MUST use a **planar pixel format** (e.g., NV12/420v = `0x34323076`). Non-planar formats (BGRA) have `PlaneCount=0` and the SPI silently no-ops.

**Confirmed test results:**

| Surface | allocSize | memoryUsed SET | memoryUsed GET | Overflow Ratio |
|---------|-----------|----------------|----------------|----------------|
| NV12 256x256 | 98,304 | 0xFFFFFFFF (4GB) | 0xFFFFFFFF | **43,691x** |
| NV12 256x256 | 98,304 | 9,830,400 (100x) | 9,830,400 | 100x |
| NV12 + overflow tiles | 98,304 | 0xFFFFFFFF | 0xFFFFFFFF | **43,691x** |

Both plane 0 and plane 1 can be independently set to arbitrary values. The kernel stores whatever value is passed — there is no bounds checking in sel 31's handler.

**Attack primitive:** Any kernel consumer that reads `memoryUsed` to determine how much valid compressed tile data exists in the surface's backing buffer will believe there are 4GB of data in a 96KB allocation. This is a kernel metadata confusion that can lead to:
- Kernel heap OOB reads if a consumer copies `memoryUsed` bytes from the backing buffer
- DMA overread if a GPU driver uses `memoryUsed` to size a DMA transfer
- Information disclosure of adjacent kernel heap contents

### What the bug does NOT give (directly)

- **No direct userspace OOB:** `IOSurfaceLock` / `IOSurfaceGetBaseAddress` maps exactly `allocSize` bytes. Attempts to read past the mapped region fault with SIGSEGV/SIGBUS.
- **No OOB in the sel 31 handler itself:** The handler writes to a fixed field in the compressed tile info struct, not to the surface data buffer. The vulnerability is that the VALUE stored is unbounded.

### Confirmed Getter Chain (kernel-side consumers receive truncated values)

Static disassembly of the IOSurface kext confirms that all tile dimension getters serve the raw stored values without re-validating against the actual allocation:

| Getter | Returns | Struct Offset | Note |
|--------|---------|---------------|------|
| `getPlaneWidthInCompressedTiles(plane)` | uint32 | base + 0x30 + plane*96 + 0x3C | Raw user-controlled value |
| `getPlaneHeightInCompressedTiles(plane)` | uint32 | base + 0x30 + plane*96 + 0x40 | Raw user-controlled value |
| `getTileDataRegionBytesPerSliceForPlane(plane)` | uint32 | compressedInfo + 0x34 | **Pre-computed truncated product** |
| `getWidthInTilesOfPlane(plane)` | uint32 | compressedInfo + 0x00 | Derived from overflow inputs |
| `getHeightInTilesOfPlane(plane)` | uint32 | compressedInfo + 0x04 | Derived from overflow inputs |

The `IOSurfaceDescriptor` getters (at `0xfffffe000b01ef58` / `0xfffffe000b01ef9c`) simply index into a per-plane array and return `ldr w0, [x10]` — no bounds check against `allocSize`. The `getTileDataRegionBytesPerSliceForPlane` (at `0xfffffe000b019780`) returns `ldr w0, [x8, #0x34]` — the pre-stored 32-bit-truncated product.

Any kernel consumer (AGX GPU driver, WindowServer compositor, Metal framework) that:
1. Reads `WidthInCompressedTiles × HeightInCompressedTiles` to determine iteration bounds
2. Uses `TileDataRegionBytesPerSlice` to size a DMA transfer or buffer copy

...will operate on a buffer (sized by `allocSize`) that is orders of magnitude smaller than what the tile metadata describes.

### Compositor path confirmation (NEW)

We tested whether the overflow surface can be routed through the standard compositing pipeline. All paths accept the corrupted surface without validation:

| Path | Result | Significance |
|------|--------|-------------|
| `CGBitmapContextCreateImage` | CGImage created 64x64 | CoreGraphics accepts it |
| `CVPixelBufferCreateWithIOSurface` | CVPixelBuffer created, locked | CoreVideo wraps it, no tile dim check |
| `IOSurfaceCreateMachPort` → `LookupFromMachPort` | Roundtrip preserves allocSize=16384 | WindowServer IPC path preserves overflow |
| `IOSurfaceLookup(ID)` | Globally visible, allocSize=16384 | Any GPU driver can find and consume it |
| `IOSurfaceSetValue` / `CopyValue` | Property ops work normally | No corruption of property store |

**No framework layer between IOSurface creation and GPU consumption validates the tile dimensions against allocSize.** The overflow surface passes through CGImage, CVPixelBuffer, Mach port serialization (the WindowServer IPC mechanism), and global lookup with the 262,148x underallocation intact.

### Exploitation complexity

The gap between the allocation and the declared tile count is controllable and can be made arbitrarily large (up to ~4GB). Exploitation requires routing the undersized surface through a kernel-side consumer (GPU driver, compositor, or another kext) that trusts the tile dimensions without re-validating against the allocation size. The compositor path confirmation above demonstrates that no intermediate layer performs this validation. On A17+ devices with SPTM, traditional heap corruption exploitation is harder, but the underallocation itself is a correctness bug regardless.

## Suggested Fix

Replace the two 32-bit `mul` instructions with 64-bit widening multiplies and overflow checks, matching the pattern used everywhere else in the function:

```asm
; Current (vulnerable):
0xc104: mul  w9, w10, w9              ; 32-bit, truncates

; Fixed:
0xc104: umull x9, w10, w9             ; 64-bit widening
0xc108: lsr  x_tmp, x9, #32           ; check high bits
0xc10c: cbnz x_tmp, overflow_error    ; reject if overflow
```

Apply the same pattern to the second multiply at `+0xc10c`.

## Files Provided

- `iosurface_overflow_poc.c` — Minimal PoC creating overflow surfaces via IOSurfaceCreate
- `iosurface_static_re_analysis.md` — Full static RE analysis of the IOSurface kext
- `VULNERABILITY_REPORT.md` — Earlier version of this report

## Timeline

- **Dec 2026:** Bug discovered via static reverse engineering of `com.apple.iokit.IOSurface` kext binary
- **Dec 2026:** Confirmed on macOS 27.0 (M1 Max) with 3 overflow test cases + control
- **Dec 2026:** Confirmed IOSurface creation succeeds with undersized allocation on iOS devices
- **Dec 2026:** Userspace mapping OOB ruled out; GPU consumption path identified as exploitation vector
- **Dec 2026:** Compositor path confirmation (CGImage, CVPixelBuffer, Mach port, global lookup)
- **Dec 2026:** Discovered private SPI for compressed tile data region (Set/Get MemoryUsedOfPlane)
- **Dec 2026:** Confirmed unbounded memoryUsed write: 4GB value stored on 96KB surface (43,691x ratio)
- **Dec 2026:** Confirmed planar format (NV12) required for SPI to function
- **Dec 2026:** This report updated
