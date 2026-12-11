# Fuzzer Status — iOS Security Research

## Current State (Dec 11, 2026 — Latest)

### Active Fuzzers

#### 1. Binary Serialization Fuzzer (v5/v6) — PRIMARY TARGET
**Binary**: `osunserialize_binary_fuzz_v6` + `osunserialize_binary_fuzz_v6_noasan` (arm64)
**Location**: `/tmp/kernel_parser_fuzz/` on MacBook Pro
**Target**: `OSSerializeBinary.cpp` — the code path ALL sandbox-reachable IOKit calls use
**Mode**: v6 (ASan) `-fork=2`, v6_noasan (UBSan only) `-fork=4`
**Logs**: `/tmp/binary_fuzz_v6_asan.log`, `/tmp/binary_fuzz_v6b.log`
**Corpus**: `corpus_binary_v6/` (240+ items, growing)

**Key v5 fix**: Arena allocator — bulk-frees all objects after each test case. Eliminates OOM from retain/release cycle leaks that killed v3/v4. `kfree_type` is a no-op (arena owns all memory); v5 had a double-free because `binary_fuzz_fixes.h` still did `free(ptr)`.

**Progress (v6)**:
- No-ASan: 11.2M+ execs, 75K exec/s, 229 PCs, 1,325 features, 240 corpus — **STABLE**
- ASan: 2.2M+ execs, 35K exec/s, 235 PCs, 1,276 features, 219 corpus — **STABLE**
- **Zero crashes, zero OOMs, zero aborts**

#### 2. XML Parser Fuzzer (patched) — SECONDARY
**Binary**: `osunserialize_kernel_fuzz_patched` (arm64, 2,420 PCs instrumented)
**Location**: `/tmp/kernel_parser_fuzz/` on MacBook Pro
**Target**: `OSUnserializeXML.y` — kernel XML parser (patched past known getTag bug)
**Mode**: `-fork=2`
**Log**: `/tmp/xml_fuzz_v4.log`

**Progress**: 1,188/2,420 PCs (49%), 7,422 features, 590 corpus, ~36K exec/s
**Crashes**: 0 (patched version explores deep past known bug)

### Confirmed Vulnerabilities

| # | Type | Location | Kernel Fix? | Sandbox Reachable? |
|---|------|----------|-------------|-------------------|
| 1 | Heap OOB Read | getTag() attribute-value loop | Yes (userspace) / **NO (kernel)** | Possibly via IOKit XML path |
| 2 | Integer Overflow | base64 `<data>` decode, `acc <<= 6` | **NO** | Possibly via IOKit XML path |
| 3 | Heap Overflow Write | OSUnserialize classic `<data>` hex | Assert only | No (boot-time only) |
| **4** | **Heap OOB Read** | **getTag() kernel parser OSUnserializeXML.y:592** | **NO — UNFIXED** | **Possibly via IOKit** |
| **5** | **Heap OOB Read** | **getTag() — same root cause, 2 new minimal reproducers** | **NO — UNFIXED** | **Possibly via IOKit** |

### Version History (Binary Fuzzer)

| Version | Issue | Fix |
|---------|-------|-----|
| v2 | `OSString::withCString` stub used `strlen()` → false crash | v3: use `strnlen(cs, len)` |
| v3 | `{}{}` double-brace from bad sed | v4: clean constructors |
| v4 | OOM from retain/release leaks + 16M objsCapacity | v5: arena allocator, cap=256 |
| v5 | `kfree_type` → `free()` double-free with arena | v6: `kfree_type` is no-op |

### Fuzzer Architecture

- **Arena allocator**: All `new`/`malloc`/`calloc` register with `arena_register()`, `arena_free_all()` after each test
- **kfree_type**: No-op (arena owns the memory)
- **release()**: No-op (arena handles cleanup)
- **Container cap**: `kStubCapMax = 256`, `objsCapacityMax = 256` in trimmed header
- **Instrumentation**: ASan + UBSan + SanitizerCoverage via Homebrew LLVM 23
- **Seeds**: 12+ binary format seeds, XML seeds
- **Platform**: MacBook Pro M1 Max (arm64e)

### IOKit Attack Surface (from Round 589 on-device)

| Driver | Type | Sandbox Accessible |
|--------|------|--------------------|
| AppleJPEGDriver | 0-5 | Yes |
| IOSurfaceRoot | 0 | Yes |
| AGXAccelerator | 1 | Yes |

#### 3. libjpeg-turbo Fuzzer — NEW, HIGH PRIORITY
**Binary**: `libjpeg_fuzz` (arm64, **69,795 PCs instrumented**)
**Location**: `/tmp/kernel_parser_fuzz/` on MacBook Pro
**Target**: libjpeg-turbo JPEG decoder — compiled from source with ASan+UBSan+SanitizerCoverage
**Mode**: `-fork=2`
**Log**: `/tmp/libjpeg_fuzz.log`

**Why**: Previous AppleJPEG fuzzer (ImageIO harness) only reached 9 PCs — system frameworks are pre-compiled without coverage instrumentation. Compiling libjpeg-turbo from source gives 69,795 instrumented PCs covering the full JPEG pipeline: header parsing, Huffman, IDCT, color conversion, NEON SIMD.

**Progress**: 2,262 PCs covered from seed corpus (3.2% of 69,795), 6,004 features, 207 corpus — actively climbing
**Seeds**: 8 hand-crafted JPEGs (baseline, progressive, EXIF, YCbCr, restart intervals, multi-DQT, ICC profile, Adobe CMYK)
**Harness**: Exercises decompress pipeline, multiple output color spaces (RGB/grayscale/YCbCr/CMYK), DCT methods (ISLOW/IFAST), scale factors
**Build**: `/opt/homebrew/opt/llvm/bin/clang` with `-fsanitize=fuzzer,address,undefined`, linked against instrumented `libjpeg.a`

### Next Steps
- **ACTIVE**: libjpeg-turbo fuzzer running — 69K instrumented PCs, highest coverage target
- **ACTIVE**: Binary v6 fuzzer running (ASan + no-ASan) — hunting for real bugs in `OSUnserializeBinary`
- **ACTIVE**: XML patched fuzzer running — exploring past known getTag bug
- Add more real-world JPEG seeds (progressive, 16-bit, truncated, CMYK)
- Build IOSurface external method fuzzer (set_value/get_value path)
- Add structure-aware mutator for binary format
