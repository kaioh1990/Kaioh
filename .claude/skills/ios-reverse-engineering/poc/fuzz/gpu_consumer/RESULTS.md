# GPU Consumer Path Proof — Target #4 Results

**Date:** December 14, 2026
**Platform:** macOS 27.0, IOSurface kext v402.5, MacBook Pro M1 Max

## Summary

The IOSurface::init 32-bit overflow found in static RE is **mitigated at runtime**.
The kernel performs 64-bit allocation math and enforces size caps.

## Test Results

### Test 1: 32-bit overflow candidates (6 variants)
All produced correctly-sized allocations. The kernel computes `(uint64_t)bpr * height`,
not `(uint32_t)(bpr * height)`.

### Test 2: Surfaces near 4GB boundary
- Surfaces at or near 4GB single-plane: **REJECTED by kernel**
- Maximum single-plane allocation appears to be below ~4GB

### Test 3: Lying metadata
- Lying IOSurfacePlaneSize: **REJECTED**
- Lying kIOSurfaceAllocSize: **REJECTED**
- BPE > BPR confusion: **REJECTED**

### Test 4: Multi-plane overflow
- NV12 with overflow-sized planes: **REJECTED**

## Conclusion

All 5 colleague-recommended static RE targets are now closed:

| # | Target | Result |
|---|--------|--------|
| 1 | memoryUsed xrefs | Dead end — kernel never reads |
| 2 | Sel 53-55 data properties | Clean — tight bounds |
| 3 | Sel 32 comm page | Dead end — userspace addr |
| 4 | GPU consumer path | **Mitigated** — 64-bit math at runtime |
| 5 | Sel 57 bridged keys | Clean — size-guarded + hardened parser |

The IOSurface kext on macOS 27.0 / iOS 27.x appears well-hardened against
the classic overflow classes. Next steps should focus on:
- Logic bugs (state machine confusion, race conditions)
- Other kext attack surfaces (AGX, AppleJPEG)
- Or entirely different attack vectors
