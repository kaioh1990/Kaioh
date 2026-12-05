# Kernelcache Offset Extraction Methodology

Date: 2026-12-05
Source: TonyGo / Reverse Society blog (2026.04), validated against iOS 16.7.12

## Overview

Kernelcaches from IPSW files are stripped of symbols. Struct offsets are
recoverable through several techniques, ordered by reliability.

## Phase 1: Accessor Functions (Most Reliable)

Functions like `proc_pid()`, `vnode_mount()`, `kauth_cred_getuid()` are
thin wrappers that read a field from a struct. When decompiled, they
directly reveal the offset.

### Pattern
```
// _proc_pid at some address
ldr w0, [x0, #0x60]    ; p_pid at offset +0x60 (32-bit, hence ldr w0)
ret
```

### Key Accessors
| Function | Reveals | Offset |
|----------|---------|--------|
| `proc_pid` | proc.p_pid | +0x60 |
| `proc_ppid` | proc.p_ppid | +0x20 |
| `proc_pgrpid` | proc.p_pgrpid | +0x28 |
| `proc_ucred` / `_proc_ucred` | proc_ro.p_ucred | +0x28 (via proc_ro) |
| `proc_name` | proc.p_name | varies by version |
| `proc_task` | proc_ro.pr_task | +0x08 (via proc_ro) |
| `get_bsdtask_info` / `task_bsd_info` | task.bsd_info | varies |
| `kauth_cred_getuid` | ucred.cr_posix.cr_uid | +0x18 (abs) |
| `kauth_cred_getruid` | ucred.cr_posix.cr_ruid | +0x1C (abs) |
| `kauth_cred_getgid` | ucred.cr_posix.cr_gid | varies |
| `vnode_vtype` | vnode.v_type | varies |
| `vnode_mount` | vnode.v_mount | varies |
| `file_socket` | fileglob → socket | varies |

### ARM64 Instruction Cheat Sheet
```
ldr w0, [x0, #IMM]   → 32-bit field at +IMM
ldr x0, [x0, #IMM]   → 64-bit field (pointer) at +IMM
ldrb w0, [x0, #IMM]  → 8-bit field at +IMM
ldrh w0, [x0, #IMM]  → 16-bit field at +IMM
add x0, x0, #IMM     → address of inline sub-struct at +IMM
```

**Warning**: Decompiler notation like `arg1[0x15a]` multiplies by element
size. Always verify against raw disassembly.

## Phase 2: Constructor / Iterator Functions

Functions that build or walk structs touch many fields:
- `proc_alloc` / `proc_init` — initializes proc fields
- `socreate_internal` — creates socket, reveals socket layout
- `pidhash` walking — reveals p_hash at proc+0xA0, confirms p_pid

### zalloc_ro_mut Size Clue
```
zalloc_ro_mut(zone_id, ptr, offset, src, size)
```
The `size` parameter reveals the total size of the read-only struct.
Example: proc_ro is 0x80 bytes.

## Phase 3: Syscall Implementations

Syscalls must read/write kernel structs at the userspace boundary:

| Syscall | Function | Reveals |
|---------|----------|---------|
| chdir(2) | sys_chdir | filedesc.fd_cdir |
| chroot(2) | chroot | filedesc.fd_rdir |
| open(2) | vn_open_auth | fileproc/fileglob chain |
| fchdir(2) | sys_fchdir | filedesc locking pattern |

## Phase 4: Cross-Reference Chains

Combine offsets from different functions to build paths:
```
socreate_internal → _current_proc → _proc_pid
(socket)            (proc pointer)  (PID field)
```

Every confirmed offset is a building block for discovering more.

## Phase 5: On-Device Discovery (Our Round 543)

With kernel R/W from SPTM race:
1. Walk allproc list (proc.p_list at +0x00)
2. At each proc, read proc.p_pid at +0x60
3. Match getpid() → found our proc
4. Read proc+0x18 → proc_ro (strip PAC)
5. Read proc_ro+0x28 → ucred (SMR decode)
6. Verify ucred+0x18 == getuid()
7. Scan for unknown offsets by probing surrounding memory

## A20 Pro / iOS 27.1 Specific Strategy

Since no published offsets exist for t8160 (A20 Pro) on iOS 27.1:

### Option A: Kernelcache extraction
1. Get IPSW for iOS 27.1 (iPhone19,2)
2. Extract kernelcache with img4lib/img4tool
3. Load in Binary Ninja / Ghidra
4. Apply Phase 1-4 methodology

### Option B: On-device discovery (Round 543)
1. Trigger CVE-2026-112611 for heap corruption
2. Win SPTM race for kernel page write
3. Bootstrap kernel R/W
4. Scan known accessor patterns in kernel text
5. Discover offsets dynamically

### Option C: KDK (Kernel Debug Kit)
- Apple sometimes publishes KDKs for major releases
- Contains dSYM with full symbol info
- Check developer.apple.com/download/more/

### Known offsets (confirmed across versions)
- proc.p_list = 0x00
- proc.p_proc_ro = 0x18 (PAC-signed)
- proc.p_pid = 0x60
- proc_ro.pr_task = 0x08 (SMR)
- proc_ro.p_ucred = 0x28 (SMR, iOS 18.4+)

### Unknown offsets (A20 Pro specific)
- task.bsd_info (0x410 from asuka4scape — UNVERIFIED)
- proc.csflags (0x2B8 from asuka4scape — UNVERIFIED)
- thread.t_tro (trend: A13=0x3a0, A15=0x3b0, A18=0x3f0, A20=???)

## Sources

- [TonyGo: Kernel R/W Not Enough](https://tonygo.tech/blog/2026/kernel-rw-not-enough-extract-offsets-from-xnu-kernelcaches)
- [kaffeindecaf/kernel-deltas](https://github.com/kaffeindecaf/kernel-deltas)
- [kaffeindecaf/offsets.yaml](https://github.com/kaffeindecaf/Apple-Bug-Bounty-Skill)
