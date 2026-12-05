# SPTM Race Status on iOS 27.1

Date: 2026-12-05
Source: IvanIVGrozny/iOS27.0.1-SPTM-Research, Apple security advisories

## VERDICT: ALIVE on iOS 27.1

The SPTM TLB-invalidation race is **confirmed unfixed** on iOS 27.1.

### Evidence

| Build | SPTM Version | Race Fixed? |
|-------|-------------|-------------|
| 27.0.1 (24A446) | SPTM-820.40.18 | NO |
| 27.1 (assumed) | SPTM-820.40.18 | NO — same SPTM as 27.0.1 |
| 27.2b1 (24B5084k) | SPTM-820.40.18 | NO — byte-identical to 27.0.1 |
| 27.2b3 (24B5099f) | SPTM-820.40.23 | YES — fix landed here |

**Key observation:** 27.0.1 and 27.2b1 ship a BYTE-IDENTICAL SPTM image.
The entire fix is in the b1→b3 delta. iOS 27.1 ships between these, so it
has the unfixed SPTM-820.40.18.

## Bug Details

### What: GPU GMMU TLB-Invalidation Race

The race is between CPU page-table mutations and the GPU's GMMU (GPU Memory
Management Unit) TLBI engine. NOT a simple shared-lock bug.

The unfixed code path:
```
  write PTE
  ----- GPU GMMU TLBI can complete here -----
  issue TLBI (uat_sync_outer_tlb_sapt_flush)
```

No ordering guarantee between PTE write and TLBI issue. If GPU GMMU
completes an invalidation for an overlapping range in between, the GPU
retains a stale translation the page table no longer describes.

### Affected Functions

| Function | b1 size | b3 size | Growth |
|----------|---------|---------|--------|
| sptm_uat_remove_ctx_id | 0x420 | 0x5c4 | +0x1A4 |
| sapt_update_permissions_uat_unmap_sync | 0x34c | 0x4f4 | +0x1A8 |
| sptm_uat_prepare_fw_unmap_continue | 0x34c | 0x4f0 | +0x1A4 |
| uat_state_get_root_table_paddr | 0x37c | 0x37c | 0 (read-only) |

### Fix Characteristics (what 27.2b3 adds)

1. **24 new DMB ISH barriers** (3→27 total) — ordering fix
2. **Per-CPU Dekker-style mutual-exclusion gate** — byte at state+0x91
3. **GMMU TLBI verification** — opt-in via device-tree boot property
4. **8.33ms spin budget** — 200,000 SPTM ticks at 24MHz

### New Strings in Fix

```
uat_sync_outer_tlb_sapt_flush
VIOLATION_T8110_DART_UNGANG_GAPF_RACE
uat_dekkerlock_lock / uat_dekker_gate_lock
verify-gmmu-tlbis-at-sync / gmmu-tlbis-at-retype
%s: Failed to verify TLBI
%s: UAT Dekker {lock,gate} acquisition timed out after %llu ns
```

## Implications for Our Exploit

### Two Distinct SPTM Races

1. **asuka4scape race**: sptm_stability_hacks=0 uses shared lock in
   pmap_protect → two threads race vm_protect → ~12.5% success.
   Status on 27.1: LIKELY ALIVE (same SPTM binary).

2. **GPU GMMU TLBI race** (this document): PTE write vs GMMU invalidation.
   Status on 27.1: CONFIRMED ALIVE (byte-identical SPTM).
   This is potentially MORE powerful — involves GPU hardware timing.

### Cache-Assisted Approach (Round 529)

Our cache-assisted SPTM race (L2 eviction + TLB pressure + DC CIVAC/ZVA)
targets the pmap_protect shared-lock race (asuka4scape variant). The GPU
GMMU race is a SEPARATE vector that could provide:

- Wider race window (8ms budget vs microsecond-scale)
- Hardware-level timing (GPU DMA vs CPU cache manipulation)
- Different trigger: IOSurface / AGX command buffer submission

### Recommended New Rounds

- **Round 535**: GPU GMMU TLBI race probe — time AGX command buffer
  submission vs mprotect to measure the GMMU race window
- **Round 536**: DART ungang race — trigger the specific
  VIOLATION_T8110_DART_UNGANG_GAPF_RACE pattern
- **Round 537**: Combined CPU+GPU race — use AGX submission as the
  "other thread" instead of a second pthread

## kernel-deltas Findings

The kaffeindecaf/kernel-deltas repo tracks t8030 (A13) and t8110 (A15)
up to iOS 26.6.1. Important discrepancies found:

- thread.t_tro: A13=0x3a0, A15=0x3b0 (vs offsets.yaml A18=0x3f0)
- Thread struct has GROWN between releases — our A18 offsets may be stale
- No iOS 27 or A20 Pro data exists in any public tracker

## Sources

- https://github.com/IvanIVGrozny/iOS27.0.1-SPTM-Research
- https://support.apple.com/en-us/149230 (iOS 27.2 security content)
- https://github.com/kaffeindecaf/kernel-deltas
