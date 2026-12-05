# zalloc_ro_mut Audit: RO-Zone Writers as Attack Surface

Date: 2026-12-05
Sources: ironPeak CVE-2026-28952 analysis, jprx CVE-2025-24118, XNU source

## Key Finding: CVE-2026-28952

**Integer overflow in `_zalloc_ro_mut` bounds check** — the ONE function
authorized to write RO zone pages. Fixed in macOS 26.5 / iOS 18.7.9.

### The Bug
```
target + len wraps past 2^64 → tiny result
bounds check compares wrapped result → passes
memcpy runs with real (huge) len → spills into adjacent slots
```

### What's in the RO Zone (all adjacent, same-type packed)
- **ucred** (credentials: cr_uid, cr_ruid, cr_svuid, cr_groups)
- **task_t** (task structures)
- **AMFI state** (provisioning profiles, entitlements)
- **Codesigning flags** (CS_VALID, CS_PLATFORM_BINARY, etc.)
- **Sandbox slots** (via l_perpolicy)
- **IPC port rights**

### The Fix (26.5)
1. Overflow check moved FIRST (adds + b.hs before anything else)
2. Per-CPU bound added via TPIDR_EL1 (sub-zone isolation)
3. Vestigial stack-overlap check REMOVED (was the actual bug)

## Sibling Writers — NOT Hardened in 26.5

The blog explicitly states these did NOT get the per-CPU bound fix:

| Writer Function | Target Zone | Status |
|----------------|-------------|--------|
| `_zalloc_ro_mut` | All RO zones | FIXED (26.5) |
| `_zalloc_ro_mut_atomic` | All RO zones | **NOT FIXED** |
| Codesigning-flag mutators | cs_blob zone | **NOT FIXED** |
| Sandbox-slot updaters | label zone | **NOT FIXED** |
| AMFI provisioning-profile writers | AMFI zone | **NOT FIXED** |
| IPC port-rights updaters | ipc zone | **NOT FIXED** |
| `zalloc_ro_update_field` | All RO zones | **UNKNOWN** |
| `zalloc_ro_update_elem` | All RO zones | **UNKNOWN** |

## Relevance to iOS 27.1 Exploit

### Direct applicability: LOW for CVE-2026-28952
- iOS 27.1 likely has the fix (shipped after 26.5)
- But iOS 27.1 does NOT have MIE (M5/A19 only, our target is A20 Pro)
- Wait — A20 Pro IS post-M5 silicon, so it MAY have MIE
- **Need to verify**: Does iPhone Duo (A20 Pro) have MIE?

### Indirect applicability: HIGH
1. **Bug class insight**: The trusted RO-zone writer is THE attack surface
2. **Sibling writer audit**: If `_zalloc_ro_mut_atomic` lacks overflow check
   on 27.1, same bug pattern could work
3. **Reaching the writer**: Syscall paths to trigger RO zone writes:
   - `setuid/seteuid/setresuid` → `kauth_cred_setresuid` → `_zalloc_ro_mut`
   - `csops_audittoken(pid, ops, useraddr, usersize)` — usersize is 64-bit!
   - `mac_set_proc/mac_set_fd/mac_set_link` — user-controlled sizes
   - `posix_spawn` with credential attributes
4. **Our SPTM race combo**: Even without the overflow, our SPTM race can
   modify the RO page while `_zalloc_ro_mut` is reading from it (TOCTOU)

## Specific Audit Targets for Our Exploit

### Priority 1: csops_audittoken
- 64-bit `usersize` flows to RO-zone writer
- Multiple ops codes write user data into codesigning slot
- Reachable unprivileged
- **Action**: Reverse the csops handler on 27.1 kernelcache

### Priority 2: mac_set_proc
- MAC labels live in RO zone (l_perpolicy)
- User-supplied buffer + user-supplied size
- **Action**: Check if `zalloc_ro_update_field` has bounds check

### Priority 3: kauth_cred_setresuid
- Triggers ucred allocation in RO zone
- Good for heap shaping (spray fork() to fill RO zone)
- **Action**: Use for predictable ucred slot layout

### Priority 4: _zalloc_ro_mut_atomic
- Atomic variant — may lack the per-CPU bound fix
- If it has the same pre-patch overflow, it's exploitable on 27.1
- **Action**: Diff against `_zalloc_ro_mut` in 27.1 kernelcache

## RO Zone Heap Shaping

From the blog:
- Same-type slots packed adjacent (all ucred together)
- Spray `fork()` to allocate ucred slots
- Exit children to create predictable holes
- Next allocation lands adjacent to target process
- **Challenge**: macOS randomizes freelist order → need info leak

## Connection to Our Existing Rounds

| Round | Relevance |
|-------|-----------|
| 520 | Credential patcher — writes to ucred fields (needs kernel R/W) |
| 533 | sooptcopyin timing — profiles syscall timing for TOCTOU |
| 534 | Two-thread SPTM race — the race primitive |
| 544 | SPTM + TOCTOU combo — combines race with setsockopt |

### New Round Needed
- **Round 545**: csops_audittoken + RO zone spray
  - `fork()` spray to fill ucred zone
  - `csops()` with controlled usersize to trigger `_zalloc_ro_mut`
  - Profile timing of csops → `_zalloc_ro_mut` path
  - If overflow is unfixed on 27.1: direct RO zone corruption

## Cross-Reference: Other CVEs in Same Fix

From the 26.5 patch:
- **CVE-2026-28951**: `_task_resume/_task_suspend` (Csaba Fitzl)
- **CVE-2026-28897**: PAC authentication on thread-name paths
- **CVE-2026-28987**: PAC authentication on qlimit paths  
- **CVE-2026-28943**: PAC authentication on allocation-name paths

Each is a closed primitive in 26.5 and an OPEN primitive in 26.4.1.
Check if any are also open on 27.1 (different release branch).

## Sources

- [ironPeak: Pardon MIE?](https://ironpeak.be/blog/bypassing-apple-mie/)
- [jprx: CVE-2025-24118 (Travertine)](https://jprx.io/cve-2025-24118/)
- [XNU RO allocator docs](https://cs.iossec.tech/xnu/latest/source/doc/allocators/read-only.md)
- [Apple: Towards next-gen XNU memory safety](https://security.apple.com/blog/towards-the-next-generation-of-xnu-memory-safety/)
