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

### AppleJPEGDriverUserClient External Methods (from symbol table):
| Method | Likely Selector |
|--------|----------------|
| initializeDecoder | sel 0 |
| initializeEncoder | sel 1 |
| startDecoder | sel 2 |
| startEncoder | sel 3 |
| startDecoderExt | sel 4 |
| startEncoderExt | sel 5 |
| startDecoder2024 | sel 6 |
| startEncoder2024 | sel 7 |
| turnOnJPEGHWForTunables | sel 8 |
| clearCoreAnalysisCounter | sel 9 |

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
2. Can we confirm the selector numbers empirically?
3. What is the _AppleJPEGDriverIOStruct2024 format?

### Cross-references:
- AppleJPEGDriver has ZERO direct BL calls to IOSurface functions
- It RECEIVES surfaces, doesn't create them
- `compressed_dma` functions (8 references) handle compressed surface DMA
- `IOSurface illegal dimensions` string = driver's own dimension validation
- `bytesPerRow and width incompatible` = driver's bytesPerRow check
