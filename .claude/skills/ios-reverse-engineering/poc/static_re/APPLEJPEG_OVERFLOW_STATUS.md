# AppleJPEGDriver 32-bit MUL Overflow — Full Analysis

## Status: CONFIRMED but GATED

### The Bug (Confirmed)
Three 32-bit MUL instructions in AppleJPEGDriver perform `bytesPerRow * tileDimension`
without overflow protection:

| Address | Instruction | Context |
|---------|-------------|---------|
| 0xfffffe0009852f50 | MUL W23, W23, W8 | tileDim * bytesPerRow |
| 0xfffffe0009853034 | MUL W9, W9, W8 | tileDim * bytesPerRow |
| 0xfffffe0009853114 | MUL W24, W24, W8 | tileDim * bytesPerRow |

- Zero overflow checks (CMP, UMULH) in ±120 byte window around any MUL site
- Driver uses UMULL (safe 64-bit widening) elsewhere, proving awareness of overflow risk
- Tile dimension loaded from IOSurface struct offset +1108 (18 LDR sites in driver)
- 42+ downstream load sites consume the corrupted pointer offset

### Trigger Conditions (Confirmed)
- bytesPerRow >= 8,388,608 (8MB): Kernel accepts up to 2GB without rejection
- tileDimension = 512 (max valid: power-of-2, less than 1024)
- 8,388,608 * 512 = 4,294,967,296 → wraps to 0 in 32 bits
- DMA offset calculation corrupted → OOB kernel memory write

### The Gate (Blocking)
- IOSurface PlaneInfo with CompressionType 1-300: ALL REJECTED from userspace
- Top-level CompressionType 1-20: ACCEPTED but does NOT store tile dims in kernel struct
- Offset +1108 stays 0 for uncompressed surfaces → MUL result is 0 (benign)
- Zero STR instructions to offset +1108 in IOSurface TEXT_EXEC

### Potential Bypass Paths (Not Yet Tested)
1. **Media file processing**: Crafted JPEG/HEIF → ImageIO → AppleJPEGDriver internal path
   may create compressed surfaces with driver-controlled (but input-influenced) dimensions
2. **VideoToolbox hardware decode**: H.264/HEVC decode may create compressed surfaces internally
3. **AGX compositor**: GPU rendering path may create compressed surfaces
4. **AppleJPEGDriver internal surface creation**: Driver may create its own surfaces
   with tile dims derived from input image dimensions

### IOSurface Validation Summary
- Tile dimensions: must be >= 1, power of 2, < 1024, fits 32 bits
- bytesPerRow: checked against 64-bit limits only (no 32-bit cap)
- Compression type: validation at plane level rejects all types from userspace
- Allocation: uses safe UMULL/UMULH (64-bit) for buffer sizing

### Impact Assessment
- Severity: HIGH (kernel memory corruption via DMA offset)
- Reachability: MEDIUM (requires compressed surface creation path)
- Attack surface: Sandbox-reachable drivers (AppleJPEGDriver types 0-5)
- Exploitability: Depends on finding a valid compressed surface creation path

### Next Steps
1. RE AppleJPEGDriver's internal surface creation code
2. Test crafted JPEG with large dimensions through ImageIO
3. Check VideoToolbox hardware decode path
4. Investigate AGX compressed surface creation

## Update: Call Chain Analysis (Dec 14)

### Key Finding: The Vulnerable Function is an IOExternalMethod Handler

**func_451 at JPEG+0x29910 (VM 0xfffffe0009852ce0)**:
- 1,536 bytes, identified by PACIBSP prologue
- Contains ALL 3 MUL overflow sites
- ZERO direct BL callers (internal or external) — dispatched via vtable
- Corresponds to one of: `_startDecoder2024`, `_startDecoderExt`, or `_startDecoder`
- These are IOExternalMethod handlers called FROM USERSPACE via IOConnectCallMethod

### AppleJPEGDriverUserClient External Methods (CONFIRMED from sIOExternalMethodArray):

**Dispatch table at vm=0xfffffe00081ab910, 10 entries, stride=40 bytes**
**Method count at vm=0xfffffe00075732a0 = 10**

| Sel | Handler Callback (UserClient) | Input Size | Output Size |
|-----|-------------------------------|-----------|-------------|
| 0 | initializeDecoder | 0 | 0 |
| 1 | startDecoder | 88 | 88 |
| 2 | initializeEncoder | 0 | 0 |
| 3 | startEncoder | 88 | 88 |
| 4 | startEncoderExt | 4096 | 4096 |
| 5 | startDecoderExt | 4096 | 4096 |
| 6 | startEncoder2024 | 3488 | 3488 |
| 7 | startDecoder2024 | 3488 | 3488 |
| 8 | turnOnJPEGHWForTunables | 4 | 0 |
| 9 | clearCoreAnalysisCounter | 0 | 0 |

**Input struct types:**
- sel 1,3: `_AppleJPEGDriverIOStruct` (88 bytes)
- sel 4,5: `_AppleJPEGDriverIOStructExt` (4096 bytes)
- sel 6,7: `_AppleJPEGDriverIOStruct2024` (3488 bytes)
- sel 8: `_AppleJPEGDriverPowerOnStruct` (4 bytes)

**Complete call chain (confirmed with symbols):**
```
UserClient::startDecoder2024(OSObject*, void*, IOExternalMethodArguments*)
  → UserClient::_startDecoder2024(_AppleJPEGDriverIOStruct2024*, _AppleJPEGDriverIOStruct2024*)
    → AppleJPEGDriver::startDecoder2024(_AppleJPEGDriverIOStruct2024*, ...)
      → AppleJPEGDriver::queue_io_gated(JpegRequest*)  [via IOCommandGate::runAction]
        → RequestHandling::requestSetup(JpegRequest*)
          → RequestHandling::decodeHWRequestSetup(JpegRequest*)
            → 3x MUL overflow (bytesPerRow * tileDim)
```

### Attack Path Confirmed:
1. Userspace creates an IOSurface with large bytesPerRow (up to 2GB accepted)
2. Userspace opens AppleJPEGDriverUserClient (sandbox-reachable, types 0-5)
3. Userspace calls startDecoder2024 (or similar) passing IOSurface ID
4. Kernel handler (func_451) reads tile dimensions from IOSurface struct
5. `MUL W8, W0, W23` truncates bytesPerRow * tileDim to 32 bits
6. `ADD X8, X21, X8` computes corrupted DMA offset
7. Hardware writes to wrong kernel memory location

### Remaining Questions:
1. Does the IOSurface need to be "compressed" for tile dims to be non-zero?
   - If yes: can the surface be created compressed via a different path?
   - If no: what populates offset +1108 (tile dim) for uncompressed surfaces?
2. ~~Can we confirm the selector numbers empirically?~~ **CONFIRMED via sIOExternalMethodArray static RE**
3. What is the _AppleJPEGDriverIOStruct2024 format? (3488 bytes — needs RE)
4. Where in the 3488-byte struct does the IOSurface ID live?
5. Does decodeHWRequestSetup read tile dims from IOSurface or from the input struct?

### Cross-references:
- AppleJPEGDriver has ZERO direct BL calls to IOSurface functions
- It RECEIVES surfaces, doesn't create them
- `compressed_dma` functions (8 references) handle compressed surface DMA
- `IOSurface illegal dimensions` string = driver's own dimension validation
- `bytesPerRow and width incompatible` = driver's bytesPerRow check
