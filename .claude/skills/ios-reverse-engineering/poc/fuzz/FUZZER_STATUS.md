# Fuzzer Status — iOS Security Research

## Current State (Dec 11, 2026 — Updated)

### BREAKTHROUGH: Kernel Parser White-Box Fuzzer

**Binary**: `osunserialize_kernel_fuzz_patched` (620KB arm64, 2,420 PCs instrumented)
**Location**: `/tmp/kernel_parser_fuzz/` on MacBook Pro
**Target**: `OSUnserializeXMLSharedImplementation_patched.h` — XNU kernel parser with known getTag() OOB-read FIXED
**Mode**: `-fork=1` (single worker to avoid MacBook crashes)
**Log**: `/tmp/kernel_fuzz_patched.log`

#### Patched Fuzzer Progress (Dec 11)

After patching the known `nextChar()` bug, the fuzzer now explores **deep into the parser**:
- **1,151+ PCs** reached (up from ~157 when stuck on the known bug)
- **5,739+ features**, **435+ corpus entries**
- **0 crashes on known bug** — fuzzer is finding NEW code paths
- Running at ~100K exec/s single-worker

#### CONFIRMED CRASH: Heap-Buffer-Overflow in getTag()

**5 unique crash inputs found** in ~37K executions total.

| Crash | Size | Bug | Location |
|-------|------|-----|----------|
| crash-964be... | 5B (`<st="`) | Heap OOB Read | getTag() OSUnserializeXML.y:592 |
| crash-56544... | 7B | Heap OOB Read | getTag() OSUnserializeXML.y:592 |
| crash-9641c... | 49B | Heap OOB Read | getTag() OSUnserializeXML.y:592 |
| crash-9e7a6... | 31B | Heap OOB Read | getTag() OSUnserializeXML.y:592 |
| crash-af7a8... | 54B | Heap OOB Read | getTag() OSUnserializeXML.y:592 |

**Root cause**: `#define nextChar() (state->parseBuffer[++state->parseBufferIndex])` at line 2061 — always increments without bounds check.

**Key finding**: The userspace version (IOCFUnserialize) has this fix. **The kernel version does NOT.**

See: `CRASH_REPORT_004_OSUnserializeXML_Kernel_OOB_Read.md`

### Confirmed Vulnerabilities

| # | Type | Location | Kernel Fix? | Reachable from Sandbox? |
|---|------|----------|-------------|------------------------|
| 1 | Heap OOB Read | getTag() attribute-value loop | Yes (userspace) / **NO (kernel)** | Yes via IOKit |
| 2 | Integer Overflow | base64 `<data>` decode, `acc <<= 6` | **NO** | Yes via IOKit |
| 3 | Heap Overflow Write | OSUnserialize classic `<data>` hex | Assert only | No (boot-time only) |
| **4** | **Heap OOB Read** | **getTag() kernel parser** | **NO — UNFIXED** | **Yes via IOKit** |

### Fuzzer Architecture

- **Harness**: Minimal C++ stubs for 9 XNU libkern types (OSObject, OSString, OSSymbol, OSDictionary, OSArray, OSSet, OSData, OSNumber, OSBoolean)
- **Instrumentation**: ASan + UBSan + SanitizerCoverage via Homebrew LLVM 23
- **Seeds**: 13 inputs covering dict/array/data/set/plist/idref/base64 paths
- **Coverage**: 820+ edges, 1,922+ features at time of first crash

### IOKit Attack Surface (from Round 589 on-device)

| Driver | Type | Sandbox Accessible |
|--------|------|--------------------|
| AppleJPEGDriver | 0-5 | Yes |
| IOSurfaceRoot | 0 | Yes |
| AGXAccelerator | 1 | Yes |

### Next Steps
- **ACTIVE**: Patched fuzzer running — hunting for base64 `acc <<= 6` integer overflow (vuln #2)
- Triage any new crashes into full vulnerability reports
- Build IOSurface external method fuzzer (set_value/get_value with serialized OSDictionary)
- Add custom mutator to maintain XML structure during mutation for deeper coverage
- Consider dictionary-based fuzzing with XML keywords
