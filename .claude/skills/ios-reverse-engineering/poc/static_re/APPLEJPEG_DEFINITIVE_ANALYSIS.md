# AppleJPEGDriver decodeHWRequestSetup — Definitive MUL Overflow Analysis

## Date: 2026-12-14

## RESOLVED: Getter Function Symbols

Using PAC-authenticated stub → __auth_got → chained fixup rebase resolution:

| Stub Address | GOT Entry | Target Symbol |
|---|---|---|
| 0xfffffe0009853eec | getAllocSize | `IOSurface::getAllocSize() const` |
| 0xfffffe0009853f2c | getPlaneWidth | `IOSurface::getPlaneWidth(unsigned) const` |
| 0xfffffe0009853f5c | getPlaneHeight | `IOSurface::getPlaneHeight(unsigned) const` |
| **0xfffffe0009853f8c** | **getPlaneBytesPerRow** | **`IOSurface::getPlaneBytesPerRow(unsigned) const`** |
| 0xfffffe0009853fac | getPlaneElementWidth | `IOSurface::getPlaneElementWidth(unsigned) const` |
| 0xfffffe0009853fdc | getPlaneBytesPerElement | `IOSurface::getPlaneBytesPerElement(unsigned) const` |

## MUL Overflow Operands — Fully Resolved

### MUL Site 1 (func+0x270):
```
W0  = IOSurface::getPlaneBytesPerRow(0)   ← user-controlled via IOSurfaceCreate
W23 = [JpegRequest + 0x454]              ← NEVER WRITTEN by AppleJPEGDriver
MUL W8, W0, W23                          ← 32-bit overflow
```

### MUL Site 2 (func+0x354):
```
W0  = IOSurface::getPlaneBytesPerRow(1)   ← user-controlled via IOSurfaceCreate
W24 = [JpegRequest + 0x454] / something  ← derived from same unwritten field
MUL W8, W0, W24                          ← 32-bit overflow
```

### MUL Site 3 (func+0x434):
```
W0  = IOSurface::getPlaneBytesPerRow(plane)
W24 = [JpegRequest + 0x454]
MUL W8, W0, W24
```

## CRITICAL FINDING: JpegRequest+0x454 Is Never Written

Exhaustive search of AppleJPEGDriver's entire TEXT_EXEC (0x2addc bytes):
- **ZERO** STR/STUR/STP instructions writing to offset 0x454 from ANY base register
- **ZERO** stores found in any helper/callee function
- Tile-related IOSurface getters store to offsets 0x230-0x244, NOT 0x454
- `isTiled()` result stored at 0x1a4, NOT 0x454
- Init function (func_3650) zeroes some nearby fields but NOT 0x454

## RESOLVED: JpegRequest Allocation Method

**JpegRequest is allocated via `IOMallocTypeImpl` (the typed kernel allocator).**

Evidence chain:
1. Resolved ALL 104 __auth_stubs to symbols via GOT chained fixup decode
2. stub[5] = `_IOMallocTypeImpl` — called at 5 sites with same type descriptor
3. Type descriptor at vm=0xfffffe00081aeda8 contains signature: **"site.JpegRequest"**
4. `IOMallocType` in modern XNU (iOS 16+/macOS 13+) calls `kalloc_type_impl` with `Z_ZERO`
5. **ALL memory returned by IOMallocType is GUARANTEED zero-initialized**

### Full stub table (allocation-relevant):
| Stub | Symbol | Purpose |
|---|---|---|
| [0] | `_IOFreeTypeImpl` | Free typed allocation |
| [1] | `_IOLockAlloc` | Lock allocation |
| [5] | **`_IOMallocTypeImpl`** | **Typed allocator (zero-initializes)** |
| [9] | `_OSObject_typed_operator_new` | OSObject C++ new |
| [82] | `__Znwm` | C++ operator new (NOT zeroed) |
| [86] | `___bzero` | Explicit zero-fill |

## FINAL VERDICT: NOT EXPLOITABLE

**JpegRq+0x454 = 0 at all times.** The allocation is zero-initialized and no code
in the driver ever writes to this offset. The MUL computes `bytesPerRow * 0 = 0`.
No integer overflow can occur.

The code IS technically buggy (unprotected 32-bit MUL on potentially large values),
but the allocator mitigation makes it unexploitable. If Apple ever changed JpegRequest
allocation to a non-zeroing allocator, or if a code path that writes to 0x454 were added,
this would become a live vulnerability.

## Pivot Targets (from colleague recommendations)
1. **IOSurface unchecked MULs** at 0xfffffe000b013eb4 and 0xfffffe000b013ec4 — different kext, may have different allocation patterns
2. **sel 32 `get_graphics_comm_page_address`** — potential kernel pointer info-leak
3. **sel 9-11 post-parse consumer path** — may have validation gaps after IOSurface property parsing

## IOSurface Tile API (confirmed in kernelcache)
- `IOSurfaceDescriptor::setIsTiled(bool)` exists
- `IOSurfaceRootUserClient::s_set_tiled` / `s_is_tiled` are external methods
- Tile properties: width, height, bytesPerTileData, bytesPerRowOfTileData, etc.
- AppleJPEGDriver imports: `isTiled()`, `getTileDataRegionOffsetOfPlane()`, `getBytesPerRowOfTileDataOfPlane()`, `getTileHeaderRegionOffsetOfPlane()`
