# Fuzzer Status — iOS Security Research

## Current State (Dec 11, 2026 — Latest)

### Active Fuzzers

#### 1. Binary Serialization Fuzzer (v3) — PRIMARY TARGET
**Binary**: `osunserialize_binary_fuzz_v3` (arm64, 367 PCs instrumented)
**Location**: `/tmp/kernel_parser_fuzz/` on MacBook Pro
**Target**: `OSSerializeBinary.cpp` — the code path ALL sandbox-reachable IOKit calls use
**Mode**: `-fork=4` (4 workers)
**Log**: `/tmp/binary_fuzz_v3.log`
**Stubs**: Faithful to kernel — `OSString::withCString(cs, len)` uses `strnlen(cs, len)` matching real `initWithStringOfLength`

**Progress**: 209+ PCs, 727+ features, 116 corpus items, actively climbing
**Crashes**: 0 (with faithful stubs — any crash found will be REAL)

**Key fix this session**: v2 fuzzer's `OSString::withCString` stub used `strlen()` (unbounded), causing a false-positive crash. Real kernel uses `strnlen(cString, inlength)`. Fixed in v3.

#### 2. XML Parser Fuzzer — SECONDARY
**Binary**: `osunserialize_kernel_fuzz` (arm64, 2,014 PCs instrumented)
**Location**: `/tmp/kernel_parser_fuzz/` on MacBook Pro
**Target**: `OSUnserializeXML.y` — kernel XML parser
**Mode**: `-fork=2 -ignore_crashes=1` (continues past known getTag crash)
**Log**: `/tmp/xml_fuzz_v3.log`

**Progress**: ~1,200/2,014 PCs (49% coverage)

### Confirmed Vulnerabilities

| # | Type | Location | Kernel Fix? | Sandbox Reachable? |
|---|------|----------|-------------|-------------------|
| 1 | Heap OOB Read | getTag() attribute-value loop | Yes (userspace) / **NO (kernel)** | Possibly via IOKit XML path |
| 2 | Integer Overflow | base64 `<data>` decode, `acc <<= 6` | **NO** | Possibly via IOKit XML path |
| 3 | Heap Overflow Write | OSUnserialize classic `<data>` hex | Assert only | No (boot-time only) |
| **4** | **Heap OOB Read** | **getTag() kernel parser OSUnserializeXML.y:592** | **NO — UNFIXED** | **Possibly via IOKit** |
| **5** | **Heap OOB Read** | **getTag() — same root cause, 2 new minimal reproducers** | **NO — UNFIXED** | **Possibly via IOKit** |

### Crash Report #005 (NEW)
**Two minimal reproducers** found by v3 session XML fuzzer:
- `<z="` (4 bytes) — triggers 1-byte OOB read past 5-byte heap allocation
- `<nnnnnnnn=    "` (15 bytes) — same getTag() OOB read, different path

See: `CRASH_REPORT_005_OSUnserializeXML_getTag_OOB_Read.md`

### Triage: v2 Binary Fuzzer Crash — HARNESS ARTIFACT
The crash found by v2 (`crash-fe5f7621...`, 21 bytes, `OSString::withCString` → `strlen()` OOB) was caused by our stub using `strlen()` instead of the kernel's `strnlen(cs, inlength)`. **Not a real kernel vulnerability.** Fixed in v3 stubs.

### Fuzzer Architecture

- **Harness stubs**: 9 XNU libkern types with behavior matching real kernel implementations
- **Header-fixing entry point**: First byte selects format (0x00-0x7F → standard binary \xD3, 0x80-0xFF → indexed \xD4)
- **Instrumentation**: ASan + UBSan + SanitizerCoverage via Homebrew LLVM 23
- **Seeds**: 12 binary format seeds, XML seeds from earlier session
- **Platform**: MacBook Pro M1 Max (arm64e)

### IOKit Attack Surface (from Round 589 on-device)

| Driver | Type | Sandbox Accessible |
|--------|------|--------------------|
| AppleJPEGDriver | 0-5 | Yes |
| IOSurfaceRoot | 0 | Yes |
| AGXAccelerator | 1 | Yes |

### Next Steps
- **ACTIVE**: Binary v3 fuzzer running — hunting for real bugs in `OSUnserializeBinary`
- **ACTIVE**: XML fuzzer running with `-ignore_crashes=1` — hunting past known getTag bug
- Build IOSurface external method fuzzer (set_value/get_value path)
- Add structure-aware mutator for binary format (maintain valid word alignment)
- Increase binary fuzzer coverage by adding more seed variety (nested containers, object refs, edge-case lengths)
