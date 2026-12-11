# IOCFUnserialize White-Box Fuzzer — Status

## Current State (Dec 11, 2026)

### Fuzzer v3 — Running on MacBook Pro

**Binary**: `iocf_unserialize_whitebox_v3`  
**Mode**: `-fork=4` (4 parallel workers)  
**Log**: `/tmp/whitebox_v3_fuzz.log`  
**PID**: 13894 (parent), spawned via `nohup`

#### Patches Applied to Target Source (`/tmp/IOKitUser/IOCFUnserialize.tab.c`)

1. **nextChar() macro (line 1883)** — Root fix for ALL NUL-overread bugs:
   - Original: `#define nextChar() (state->parseBuffer[++state->parseBufferIndex])`
   - Patched: `#define nextChar() (state->parseBuffer[state->parseBufferIndex] ? state->parseBuffer[++state->parseBufferIndex] : (char)0)`
   - Effect: Once the parser reaches NUL (end of input), `nextChar()` returns 0 forever without advancing. Prevents OOB reads in ALL code paths at once.

2. **Attribute-value loop (line ~1992)** — Previously patched in v2:
   - `while (c != '"')` → `while (c != '"' && c != 0)`

3. **Base64 integer overflow (line ~2179)** — Previously patched in v2:
   - `acc <<= 6;` → `acc = (acc & 0xFFFFFF) << 6;`

#### Early Results (first 28 seconds)
- **Coverage**: 1,137 edges (up from 961 in v1 unpatched fuzzer)
- **Features**: 5,837 (up from 4,774)
- **Corpus**: 397 entries (up from 61 seeds)
- **Throughput**: ~31K exec/s across 4 workers
- **Crashes**: 0 (all known bugs patched — fuzzer explores deeper)
- **Total executions**: 2.5M+

### Confirmed Vulnerabilities

| # | Type | Location | Kernel Fix? | Userspace Reachable? |
|---|------|----------|-------------|---------------------|
| 1 | Heap OOB Read | getTag() attribute-value loop | Yes (NUL check) | Yes |
| 2 | Integer Overflow | base64 `<data>` decode, `acc <<= 6` | **NO** | Yes |
| 3 | Heap Overflow Write | OSUnserialize classic `<data>` hex, buflen not updated | Only assert() (compiled out in release) | **No** (boot-time only) |

### Next Steps
- Monitor v3 fuzzer output for NEW crash classes
- Seed AppleJPEG fuzzer with real JPEG files (progressive, CMYK, 16-bit, EXIF)
- Build IOSurface property-handling harness (set_value/get_value selectors 9, 10, 11, 26)
- Triage any new crashes toward a report
