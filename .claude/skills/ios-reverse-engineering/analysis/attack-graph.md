# Full Exploit Chain Attack Graph

Target: iPhone Duo (iPhone19,2, t8160, A20 Pro), iOS 27.1
CVE: CVE-2026-112611 (CoreGraphics PDF ShadingType 5 OOB write)
Goal: Sileo installation (jailbreak)
Date: 2026-12-05

## Chain Overview

```
[Trigger]  PDF OOB Write (CVE-2026-112611)
     |
     v
[Stage 1]  Heap-mode CMM splice → controlled heap corruption
     |
     v
[Stage 2]  KASLR bypass (multiple vectors)
     |
     v
[Stage 3]  SPTM race → kernel page write primitive
     |
     v
[Stage 4]  Kernel R/W via TOCTOU or proc walk
     |
     v
[Stage 5]  Credential patch (uid=0, sandbox escape)
     |
     v
[Stage 6]  Post-exploitation (bootstrap + Sileo)
```

## Stage 0: Trigger — CVE-2026-112611

**Round 513 (r508_exploit)**: CoreGraphics PDF OOB write
- ShadingType 5 `/Function` returns N=9000 outputs
- ColorSpace expects 3 (DeviceRGB)
- Buffer sized for 3 components, filled with 9000
- OOB write into heap-adjacent allocations

**Round 514 (r508_7c_only)**: Lean canary — Phase 7C only
- Targeted heap corruption with VPR=130
- FunctionType 2, sink-index=1231
- TBI 0x40 tag for heap pointer tracking
- Canary value: 0x000000010a6bcc00

**Rounds 535-537**: ShadingType variant PoCs
- R535: ShadingType 4 (free-form Gouraud) variant
- R536: ShadingType 6 (Coons patch) variant
- R537: ShadingType 7 (tensor-product patch) variant

**Status**: CONFIRMED WORKING (canary seen on device)

## Stage 1: KASLR Bypass

Multiple parallel vectors — run all, use first success:

| Round | Method | Confidence | Notes |
|-------|--------|------------|-------|
| 515 | AppleKeyStore OOB read (CVE-2026-65343) | HIGH | Direct kptr leak |
| 516 | RW region scan (asuka4scape Phase 1) | MEDIUM | mach_vm_region for kernel range values |
| 532 | sysctl sweep + kpc counters | LOW-MED | 25 sysctls + kperf.framework |
| 539 | GPU GMMU service probe | LOW | AGX selector info leak |

**Key constraint**: One ColorSync walk per cold process (CVE-2026-112611
budget). KASLR bypass must come from a DIFFERENT vector.

## Stage 2: SPTM Race — Kernel Write Primitive

**Two distinct SPTM race vectors on iOS 27.1:**

### Vector A: pmap_protect shared-lock race (asuka4scape)
- sptm_stability_hacks=0 → shared lock in pmap_protect
- Two threads race vm_protect on same page → ~12.5% base rate
- **Status**: Likely alive (same SPTM-820.40.18 as 27.0.1)

| Round | Purpose |
|-------|---------|
| 517 | SPTM race sanity check |
| 518 | SPTM race kernel string read |
| 529 | Cache-assisted SPTM race (L2 eviction + TLB pressure) |
| 534 | Two-thread production SPTM race |

### Vector B: GPU GMMU TLBI race (IvanIVGrozny)
- PTE write ↔ GMMU invalidation ordering gap
- sapt_update_permissions_uat_unmap_sync lacks barrier in 27.1
- Window: up to 8.33ms (Dekker budget in fixed version)
- **Status**: CONFIRMED ALIVE (byte-identical SPTM to 27.0.1)

| Round | Purpose |
|-------|---------|
| 539 | GPU GMMU TLBI race window probe |
| 542 | IOSurface GPU memory + DART timing |

### Cache Assist (applies to both vectors)
- L2 eviction sweep (16MB)
- TLB pressure (4096 pages)
- DC CIVAC flush (clean+invalidate)
- DC ZVA flooding (zero-fill cache lines)
- Target: 12.5% → 30-60% success rate

## Stage 3: TOCTOU Combination (SPTM + double-copyin)

SPTM race writes to READ-ONLY userspace pages between kernel reads.

| Round | Target | Priority |
|-------|--------|----------|
| 533 | sooptcopyin timing profile | Done |
| 544 | SPTM + setsockopt TOCTOU race | Ready |
| (pending) | VFS cluster_read_ext pattern | HIGH |
| (pending) | zalloc_ro_mut callers audit | HIGH |
| (pending) | NECP TLV parsing | MEDIUM |

## Stage 4: Kernel R/W

After SPTM race provides write primitive:

1. **Arbitrary kernel read**: SPTM race + mapped kernel page
2. **Proc walk**: allproc → p_list → find our PID
3. **Credential pointer**: proc → proc_ro → p_ucred (SMR-encoded)

**Round 520 (r520_credential_patch)**: Complete post-exploitation
- xpaci_strip() for PAC on proc_ro pointer
- smr_decode() for ucred and task pointers
- T1SZ=0x11, SMR_base=2

## Stage 5: Credential Patch

**Round 520 performs all of these:**

### 5a: UID escalation
```
ucred + 0x18 (cr_uid)  → 0
ucred + 0x1C (cr_ruid) → 0
ucred + 0x20 (cr_svuid) → 0
ucred + 0x68 (cr_rgid)  → 0  [FIXED: was 0x28]
ucred + 0x6C (cr_svgid) → 0  [FIXED: was wrong]
```

### 5b: Sandbox escape
Indirect chain: ucred → cr_label(+0x78) → l_perpolicy[1](+0x10) → NULL
(Does NOT use direct proc+0x3C0 — that offset doesn't exist in proc_ro model)

### 5c: CS flags
proc.csflags(0x2B8) |= CS_PLATFORM_BINARY | CS_GET_TASK_ALLOW
(**Warning**: 0x2B8 is from asuka4scape only, unverified for A20)

## Stage 6: Post-Exploitation

After root + sandbox escape + CS flags:
1. Mount rootfs read-write
2. Install bootstrap (procursus or elucubratus)
3. Install Sileo package manager
4. Install substrate/substitute for tweak injection

## Device-Specific Concerns (A20 Pro / t8160)

### Confirmed Offsets (KDK-verified)
| Struct.field | Offset | Source |
|---|---|---|
| proc.p_proc_ro | 0x18 | offsets.yaml, PAC-signed |
| proc.p_pid | 0x60 | offsets.yaml + asuka4scape |
| proc_ro.pr_task | 0x08 | offsets.yaml, SMR-encoded |
| proc_ro.p_ucred | 0x28 | offsets.yaml (18.4+), SMR-encoded |
| ucred.cr_label | 0x78 | offsets.yaml |
| label.l_perpolicy[1] | 0x10 | offsets.yaml |
| posix_cred.cr_uid | 0x18 (abs) | offsets.yaml |
| posix_cred.cr_rgid | 0x68 (abs) | offsets.yaml [FIXED] |

### Unverified Offsets (A20 / 27.1 specific)
| Struct.field | Value | Source | Risk |
|---|---|---|---|
| task.bsd_info | 0x410 | asuka4scape ONLY | HIGH — not in offsets.yaml |
| proc.csflags | 0x2B8 | asuka4scape ONLY | HIGH — not in offsets.yaml |
| thread.t_tro | 0x3f0 (A18 guess) | offsets.yaml | MEDIUM — A20 likely different |
| T1SZ | 0x11 | offsets.yaml (A16+) | LOW — likely correct |
| SMR base | 2 | offsets.yaml (17-26) | MEDIUM — 27.x unverified |

### Key Architecture Notes
- SoC: t8160 (A20 Pro)
- Build: 27.1
- SPTM: SPTM-820.40.18 (unfixed, same as 27.0.1)
- Kernel: KernelManagement_host-514.x.x (precise version TBD)
- MIE/MTE: OFF in PDF rendering path (Lockdown Mode is OFF)
- PAC: arm64e (confirmed on A20 Pro)
- Page size: 16384

## Round Inventory

### Trigger + Heap Corruption
| # | Name | Status |
|---|------|--------|
| 513 | CoreGraphics PDF OOB write | Ready |
| 514 | Lean canary (Phase 7C only) | Ready |
| 535 | ShadingType 4 variant | Ready |
| 536 | ShadingType 6 variant | Ready |
| 537 | ShadingType 7 variant | Ready |

### KASLR Bypass
| # | Name | Status |
|---|------|--------|
| 515 | AppleKeyStore OOB KASLR | Ready |
| 516 | RW region scan | Ready |
| 532 | sysctl sweep + kpc | Ready |
| 539 | GPU GMMU service probe | Ready |

### SPTM Race
| # | Name | Status |
|---|------|--------|
| 517 | SPTM race sanity | Ready |
| 518 | SPTM kernel string read | Ready |
| 529 | Cache-assisted SPTM race | Ready |
| 534 | Two-thread production race | Ready |
| 542 | IOSurface GPU + DART timing | Ready |

### TOCTOU / Post-Exploitation
| # | Name | Status |
|---|------|--------|
| 519 | IOSurface property spray | Ready |
| 520 | Credential patcher | Ready (fixed) |
| 522 | JIT probe + CS_DEBUGGED | Ready |
| 533 | sooptcopyin TOCTOU tester | Ready |

### RO Zone Exploitation (CVE-2026-28952 class)
| # | Name | Status |
|---|------|--------|
| 547 | csops + RO zone heap spray | Ready |
| 548 | MIE/EMTE detection + RO zone mapping | Ready |

### Reconnaissance
| # | Name | Status |
|---|------|--------|
| 521 | IOHIDEventSystem hinge probe | Ready |
| 540 | On-device offset extractor | Ready |
| 541 | Sandbox profile + entitlements | Ready |
| 543 | Runtime offset discovery (needs kR/W) | Ready |

### Support (earlier rounds, 493-512)
Various IOSurface, AVE, IOMFB probes — all ready

## Recommended Test Sequence

**Phase 1: Recon (run first)**
```
540 → 541 → 548 → 539 → 532
```
Device ID, offsets, sandbox profile, MIE detection, KASLR probes

**Phase 2: Trigger verification**
```
514 → 513
```
Canary check → full PDF OOB write

**Phase 3: SPTM race**
```
517 → 534 → 529
```
Sanity → production race → cache-assisted race

**Phase 4: KASLR**
```
515 → 516
```
KeyStore → VM region scan

**Phase 5: RO Zone + Exploitation**
```
547 → 518 → 520
```
csops RO spray → Kernel read → credential patch

## Sources
- https://github.com/IvanIVGrozny/iOS27.0.1-SPTM-Research
- https://github.com/Arch087146/iOS-27.0.1-27.2-jailbreak-patch-analysis
- https://github.com/kaffeindecaf/kernel-deltas
- https://github.com/kaffeindecaf/Apple-Bug-Bounty-Skill (offsets.yaml)
- asuka4scape (privatedante1-arch)
