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

## Conclusion

**JpegRq+0x454 retains its value from allocation.** Two scenarios:

### Scenario A: Zero-initialized allocation (IOMallocType/kalloc_type)
- 0x454 = 0
- MUL computes `bytesPerRow * 0 = 0`
- **NOT EXPLOITABLE** — overflow cannot occur

### Scenario B: Non-zero-initialized allocation (IOMalloc/zone reuse)
- 0x454 = stale data from previous allocation
- **POTENTIALLY EXPLOITABLE** as uninitialized memory vulnerability
- Attack: heap spray → free → trigger JpegRequest alloc → stale value used in MUL
- Combined vuln class: uninitialized read + integer overflow → DMA corruption

## Next Steps
1. Determine JpegRequest allocation method (IOMallocType vs IOMalloc vs zone)
2. If non-zeroed: this is a combined uninitialized-memory + integer-overflow vulnerability
3. Check IOSurface tile creation from sandbox (can user create tiled surfaces?)

## IOSurface Tile API (confirmed in kernelcache)
- `IOSurfaceDescriptor::setIsTiled(bool)` exists
- `IOSurfaceRootUserClient::s_set_tiled` / `s_is_tiled` are external methods
- Tile properties: width, height, bytesPerTileData, bytesPerRowOfTileData, etc.
- AppleJPEGDriver imports: `isTiled()`, `getTileDataRegionOffsetOfPlane()`, `getBytesPerRowOfTileDataOfPlane()`, `getTileHeaderRegionOffsetOfPlane()`
