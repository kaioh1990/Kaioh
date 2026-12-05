# VFS TOCTOU Targets for SPTM Race Combination

Date: 2026-12-05
Sources: 8kSec DarkSword analysis, HackTricks, Midas (EPFL)

## DarkSword Chain (CVE-2025-43520)

### What it was
- VFS race in cluster_write_contig / cluster_read_contig
- Attacker remaps virtual region to physically non-contiguous mapping
  during the race window between vnode attribute read and page-in
- Kernel assumes adjacent pages → reads/writes wrong physical memory
- Result: physical + virtual kernel R/W

### Status on iOS 27.1: DEAD
- Patched in iOS 26.1 (kernel), 26.3 (full chain)
- Specific pattern is gone

### Why it matters for us
The PATTERN is what matters, not the specific CVE:
1. VFS operations involve multi-step sequences with multiple reads
2. Between check (vnode state) and use (I/O operation), state can change
3. Our SPTM race is MORE powerful: modifies READ-ONLY pages

## Potential VFS TOCTOU Targets (Unfixed Patterns)

### 1. vm_map_get_upl double-call (UNVERIFIED)
- Source: ABrake27 GitHub repo (treat as unverified)
- Claims: double `vm_map_get_upl()` in cluster layer
- Path: cluster_write_ext / cluster_read_ext
- If real: user page list constructed, then re-read for I/O submission
- **Status**: Needs verification from XNU source or kernelcache

### 2. COW (Copy-on-Write) Aliasing
- Source: HackTricks, well-documented class
- Pattern: kernel maps user page COW, reads from it, page gets COW-faulted
- Attacker modifies the COW page between kernel reads
- Our SPTM race angle: modify READ-ONLY COW page (kernel trusts it more)
- **Status**: Hardened in modern XNU but pattern worth checking

### 3. Vnode TOCTOU (Classic Pattern)
- File metadata changes between check and use
- open() checks permissions → race → file replaced → kernel reads wrong file
- Our angle: not directly useful (file-level, not memory-level)

## Connection to Our SPTM Race

The key insight from double-copyin-research.md still applies:
Traditional double-fetch requires shared memory or mmap tricks.
Our SPTM race is MORE POWERFUL because:
- Modifies READ-ONLY pages (kernel trusts more)
- Kernel may skip re-validation on RO page data
- Works at the PTE level (hardware-enforced, then toggled)

### Best combination for VFS
1. mmap a file-backed page as READ-ONLY
2. SPTM race toggles page to RW, writes new content
3. VFS operation reads "trusted" file data from the page
4. Data has changed between VFS check and VFS use

## Recommended Priority

VFS TOCTOU is LOWER priority than the zalloc_ro_mut audit because:
1. DarkSword's specific bug is dead on 27.1
2. Remaining VFS patterns are speculative
3. The zalloc_ro_mut sibling writers are a confirmed unpatched class
4. csops_audittoken has a clear path to RO zone writes

Focus on: csops → zalloc_ro_mut → ucred corruption

## Sources

- [8kSec: DarkSword Kernel Escalation](https://www.8ksec.io/darksword-kernel-escalation-cve-2025-43510-43520/)
- [TheRealClarity: DarkSword writeup](https://therealclarity.github.io/blog/clearsword/)
- [HackTricks: XNU vm_map COW/Vnode TOCTOU](https://hacktricks.wiki/en/binary-exploitation/ios-exploiting/xnu-vm-map-cow-vnode-toctou.html)
- [Midas: Systematic Kernel TOCTTOU Protection](https://hexhive.epfl.ch/publications/files/22SEC.pdf)
