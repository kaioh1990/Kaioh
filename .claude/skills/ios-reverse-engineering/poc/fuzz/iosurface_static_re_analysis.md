# IOSurface Static Reverse Engineering Analysis
## iOS/macOS 27 — com.apple.iokit.IOSurface v402.5

### Key Findings

#### 1. `s_set_value` (Selector 9) — The Serialized Property Path

**Call chain:**
```
s_set_value (external method dispatcher)
  → IOSurfaceRootUserClient::set_value(IOSurfaceValueArgs, uint, IOSurfaceValueResultArgs)
    → IOSurface::setValue(OSString, OSMetaClassBase, uint*)
      → IOSurface::setValue(OSSymbol, OSMetaClassBase, uint*)
        → IOSurface::set_value(OSSymbol, OSMetaClassBase, uint*)  [CORE]
```

**Key observations from `s_set_value` (0xfffffe000b028924):**
- Default return is `0xe00002c2` (kIOReturnBadArgument)
- Loads struct input from `IOExternalMethodArguments` offset 0x58 (output size) and 0x40 (struct input ptr)
- If struct input exists, authenticates PAC pointer (autda with discriminator 0xcda1)
- Calls vtable method at offset 0x228 with arg `w1=0x1000` (4096) — likely OSUnserializeBinary with max size
- Then calls vtable method at offset 0x138 — getting the parsed key
- Also reads from offset 0x1f0 of the parsed object
- Minimum input struct size check: `cmp w2, #0xd` — input must be >= 13 bytes
- Falls through to `IOSurfaceRootUserClient::set_value()` with the parsed key, value, and output args

**Key observations from `set_value` (0xfffffe000b02c5e8):**
- First thing: `retainSurface(surfaceID)` — validates surface exists
- Allocates buffer via zalloc: `sub x1, x8, x0` where x8 = inputArg + inputSize, x0 = inputArg + 12
  - **This is size = inputSize - 12** — the serialized data portion after the 12-byte header
- Allocates an OSUnserialize object (vtable 0x218, then 0x218 again with arg 0 then arg 1)
- Calls `IOSurface::setValue(OSString, OSMetaClassBase, uint*)` with parsed key+value
- Releases the surface on exit

**Key observations from `IOSurface::set_value` (0xfffffe000b014a84) [CORE]:**
- Acquires lock at IOSurface offset 0x178 (authenticated pointer)
- Increments version counter at lock+0x20: `orr w8, w8, #1; add w8, w8, #2`
- Stores new version to output result arg `str w8, [x3]`
- Lazy-initializes values dict: if `[x0, #0x1a8]` is null, calls `init_values()`
- Key validation: calls vtable method at offset 0x178 with string "IOSurfaceValues" — checks if key is in allowed list
- If key IS in allowed list (w0 != 0): sets success flag, marks change
- If key NOT in allowed list: performs type checking via vtable 0x178 with second string
- After validation: calls `OSDictionary::setObject(OSSymbol, OSMetaClassBase)` at dict+0x1f0
- Post-set: emits ktrace debug info, creates IOSurfaceMemoryTag if needed
- Stack canary check at function exit

#### 2. `s_set_data_property` (Selector 53) — Raw Data Property **[HIGH INTEREST]**

**Call chain:**
```
s_set_data_property (thin wrapper)
  → IOSurfaceRootUserClient::set_data_property(uint surfaceID, uint64 offset, uint64 size, const void* data)
    → IOSurface::setDataProperty(uint64 index, size_t size, const void* data)
```

**Key observations from `s_set_data_property` (0xfffffe000b02a050):**
- **NO PAC authentication on input** — it's a thin wrapper
- Rejects if struct output exists (`cbz x8` at offset 0x40)
- Reads from scalar input: `surfaceID = [x8]`, `offset = [x8+0x8]`
- Passes through to internal `set_data_property` with size from `[x2, #0x38]` and data from `[x2, #0x30]`

**Key observations from `IOSurface::setDataProperty` (0xfffffe000b01a818):**
- **INDEX CHECK: `cmp x1, #0x5`** — maximum 6 data properties (indices 0-5)
- **SIZE CHECK: `cmp x2, #0x400`** — maximum 1024 bytes per property
- If size > 0 but data ptr is null → returns error
- Acquires surface lock
- Calculates slot address: `base = surface + 0x1b0`, validates `surface + 0x210 - base` doesn't overflow
- **Slot calculation: `lsl w10, w21, #4` → index * 16** — each slot is 16 bytes (ptr + size)
- **Bounds check: `add w11, w10, #0x10; cmp w11, w9`** — ensures slot + 16 <= buffer end
- If existing data at slot: frees old allocation via kfree
- Allocates new buffer of `size` bytes, copies data in via memcpy
- Sets dirty bit in surface properties mask at lock+0x2f

**VULNERABILITY ASSESSMENT:** The size arithmetic looks correct (uses `uxtw` extension, checks carry). The index check (< 6) and size check (<= 1024) are tight. However:
- The `adds x24, x8, w10, uxtw` with subsequent carry/sign checks suggests Apple was specifically worried about overflow here
- The slot region is at fixed offsets in the IOSurface object (0x1b0 to 0x210) — 96 bytes = 6 slots × 16 bytes

#### 3. `s_get_data_property` (Selector 54) — Raw Data Retrieval

- Calls `IOSurface::getDataProperty(uint64 index, size_t maxSize, size_t* actualSize, void* outBuf)`
- Special error code `0xe00002e8` (744) returned for "data too large for output buffer"
- Uses stack canary for overflow protection
- Writes actual copied size to output struct fields

#### 4. `s_get_graphics_comm_page_address` (Selector 32) — **INFO LEAK CANDIDATE**

**Key observations (0xfffffe000b029650):**
- Loads pointer from `[x0, #0x138]` — the accelerator/graphics object
- If null, returns `0xe00002bd` (kIOReturnNotAttached)
- Authenticates PAC pointer, reads vtable at offset 0x138, calls method
- **Writes returned value directly to output struct: `str x8, [x19]`**
- Returns 0 (success) after storing

**FINDING:** This returns a kernel virtual address (the graphics comm page mapping address) to userspace. On SPTM devices, this mapping may reveal a kernel pointer. However, the comm page is a known shared mapping, so this is likely intentional — Apple maps it at a known address. Still worth investigating what exactly it returns.

#### 5. `s_set_corevideo_bridged_keys` (Selector 57) — Complex Serialized Path

- Takes struct input like `s_set_value` — deserializes via OSUnserializeBinary (vtable 0x228 with max 0x1000)
- Another serialized property path, less tested than set_value

### Dispatch Architecture

All external methods are protected by:
1. **PAC (Pointer Authentication):** Every vtable call uses `blraa`/`autda` with per-site discriminators
2. **Stack canaries:** Critical functions check canary at exit
3. **Lock protection:** Surface lock at offset 0x50 (via method), properties lock at offset 0x178

### Restricted vs Normal Table

The `sMethodDescsRestricted` table is 0x9d8 bytes after `sMethodDescs`. Given 64 entries × 24 bytes each = 1536 bytes for the normal table, and the restricted table starts at +0x9d8 (2520), there's a gap suggesting different entry sizes or count. Need to dump the raw table bytes to determine which selectors are blocked for sandboxed apps.

### Priority Targets for Targeted Fuzzing

1. **Selector 9 (s_set_value):** OSUnserializeBinary → setValue path. The deserialization + type-walking is the richest attack surface. Build structure-aware fuzzer using IOSurface public API.

2. **Selector 53/54 (data properties):** Index 0-5, max 1024 bytes. The arithmetic looks correct but the fixed-offset slot region (0x1b0-0x210) in the IOSurface object is worth probing for off-by-one or concurrent access bugs.

3. **Selector 43 (s_set_gpu_policy_dict):** Another serialized dictionary path, potentially less hardened than set_value.

4. **Selector 57 (s_set_corevideo_bridged_keys):** Third serialized path.

5. **Selector 32 (comm page address):** Potential info leak — returns kernel pointer to userspace.

### CRITICAL FINDING: Integer Overflow in `IOSurface::parse_properties` (0xfffffe000b00ab8c)

This function parses the creation dictionary and calculates allocation sizes for surface planes. It contains **38 multiply instructions**, of which **12 lack proper overflow protection** and **3 have NO overflow check at all**.

#### Vulnerability Pattern 1: Weak bit-35 check (0xc080–0xc094)

```asm
0xc074: ldp  w10, w11, [x27]           ; width, height from plane struct
0xc078: ldr  x12, [sp, #0x38]
0xc07c: and  x12, x12, #0xffff         ; bytesPerElement (16-bit)
0xc080: umull x10, w12, w10            ; *** bytesPerElement * width (NO CHECK) ***
0xc084: mov  x12, #7                    ; alignment constant
0xc088: madd x10, x10, x11, x12        ; *** (bpe*width) * height + 7 (NO CHECK) ***
0xc08c: lsr  x11, x10, #0x23           ; CHECK BIT 35 (not 32!)
0xc090: cbnz x11, error                 ; catches >8GB only
0xc094: lsr  x10, x10, #3              ; align down (divide by 8)
```

**Bug class:** The overflow check at 0xc08c shifts by 0x23 (35 bits), meaning it only catches results >= 2^35 (8GB). But a crafted `bytesPerElement * width * height` that overflows 64 bits to produce a value < 2^35 passes through. Example: `bpe=0xFFFF, width=0x20001, height=0x20001` → product wraps around 64-bit arithmetic, producing a small result that passes the bit-35 check but allocates far less memory than the actual pixel data needs.

#### Vulnerability Pattern 2: 32-bit truncating multiplies (0xc104–0xc110)

```asm
0xc100: ldp  w9, w10, [x27, #0x14]     ; height, width from plane struct
0xc104: mul  w9, w10, w9               ; *** height * width as 32-BIT (truncates!) ***
0xc108: ldr  w10, [x27, #0x2c]         ; bytesPerPlane
0xc10c: mul  w9, w9, w10               ; *** (h*w) * bytesPerPlane as 32-BIT (truncates!) ***
0xc110: cmp  x8, x9                    ; compare 64-bit allocSize vs 32-bit product
```

**Bug class:** These are **32-bit `mul w` instructions** that silently truncate. If `height * width > 2^32`, the product wraps. The comparison at 0xc110 is `cmp x8, x9` — comparing a 64-bit allocation size against a truncated 32-bit product. This is a classic 32/64-bit width mismatch. If the 32-bit product wraps to a small value, the comparison passes even though the actual pixel count is far larger.

**However:** This path is reached only when `w8 >= 2` (from `cmp w8, #2` at 0xc0d0 and the `bl` at 0xc0ec), and x8 is loaded from a function call result that itself has overflow checks. Need to verify if the truncated comparison is reachable with attacker-controlled values.

#### Vulnerability Pattern 3: umaddl without overflow check (0xc04c)

```asm
0xc03c: ldp  w8, w28, [x27, #0x18]     ; field1, field2 from plane struct
0xc040: ldrb w9, [x27, #0x22]          ; shift amount
0xc044: lsr  w25, w8, w9               ; field1 >> shift
0xc048: ldr  w9, [x27, #8]             ; offset field
0xc04c: umaddl x10, w28, w25, x9       ; *** field2 * (field1>>shift) + offset (NO CHECK) ***
0xc060: cmp  x10, x9                   ; bounds check against limit
0xc064: ...
0xc068: b.hi error
```

**Bug class:** `umaddl` performs unsigned multiply-add: `x10 = (w28 * w25) + x9` where all three values come from the plane descriptor struct. If `w28 * w25` overflows 32 bits, the `umaddl` widening captures it in 64 bits, BUT the subsequent bounds check compares against a limit that may itself be derived from the same potentially-overflowing fields.

#### Plane struct layout (x27 base, from load patterns)

| Offset | Field          | Width | Used in         |
|--------|----------------|-------|-----------------|
| 0x00   | width          | w32   | mul patterns    |
| 0x04   | height         | w32   | mul patterns    |
| 0x08   | offset         | w32   | umaddl          |
| 0x0C   | planeOffset    | w32   | madd            |
| 0x10   | field4         | w32   | mul             |
| 0x14   | rowBytes/h2    | w32   | mul patterns    |
| 0x18   | field6         | w32   | lsr/umaddl      |
| 0x1C   | field7         | w32   | umaddl          |
| 0x22   | shiftAmount    | b8    | lsr             |
| 0x24   | elemSizeLimit  | h16   | cmp             |
| 0x26   | elemOffset     | h16   | sub             |
| 0x2C   | bytesPerPlane  | w32   | mul patterns    |
| 0x30   | allocRowBytes  | w32   | mul             |
| 0x34   | allocSize      | w32   | store/load      |
| 0x38   | field14        | w32   | store           |

#### Exploitation considerations

1. These fields come from the **creation properties dictionary** (OSDictionary passed to IOSurface::create). The attacker controls:
   - IOSurfaceWidth, IOSurfaceHeight
   - IOSurfaceBytesPerElement, IOSurfaceBytesPerRow
   - IOSurfacePlaneInfo array (per-plane width, height, bytesPerElement, bytesPerRow, offset)
   
2. The plane struct at x27 is populated during parse_properties from the deserialized OSDictionary. Each IOSurfacePlaneInfo entry populates one of these structs.

3. **Most promising path:** Pattern 2 (32-bit truncating mul) — if we can reach the comparison at 0xc110 with attacker-controlled plane dimensions where `height * width * bytesPerPlane` wraps 32 bits, the comparison becomes `allocSize >= small_wrapped_value`, which trivially passes.

4. The allocation would then be sized for the (correctly calculated) `allocRowBytes * height` from Pattern 1's path, but the validation check that this allocation is "big enough" would use the truncated product, allowing an undersized allocation to pass validation.

### Next Steps

1. ~~Dump the raw sMethodDescs and sMethodDescsRestricted tables~~ DONE — see dispatch_table.md
2. **Build a targeted creation-properties fuzzer** that exercises the integer overflow patterns in parse_properties via IOSurfaceCreate() with crafted PlaneInfo entries
3. **Verify Pattern 2 reachability:** Trace the exact conditions to reach the 32-bit mul path at 0xc104
4. **Test on device:** Craft an IOSurface creation dictionary with large plane dimensions and verify whether the kernel allocates an undersized buffer
5. Disassemble `s_create_memory_pool` (selector 49) — memory management operations are historically buggy

## Handler-Level Disassembly Findings (Round 595+)

### s_set_corevideo_bridged_keys (0xb02a0f4)
- Same IOSurfaceValueArgs format (12-byte header + serialized data)
- Same 13-byte minimum size check (`ccmp w2, #0xd`)
- IOMemoryDescriptor path: maps up to 4KB via vtable+0x228
- Calls `set_corevideo_bridged_keys(IOSurfaceValueArgs*, uint32_t)`

### s_get_data_value (0xb029300)
- Reads BOTH input and output descriptors/structures
- IOExternalMethodArguments offsets used:
  - +0x30: structureInput (IOSurfaceValueArgs*)
  - +0x38: structureInputSize
  - +0x40: structureInputDescriptor
  - +0x58: structureOutput
  - +0x60: structureOutputSize
  - +0x70: (additional output field from descriptor path)
- Same 13-byte input check
- Has stack canary protection
- Calls `get_data_value(IOSurfaceValueArgs*, void*, uint32_t, uint32_t*)`
- **Data exfil path**: writes kernel data back to userspace output buffer

### s_set_bulk_attachments (0xb029548) — HIGH INTEREST
- **Dead simple dispatch**: loads structureInput (+0x30) and jumps directly to
  `set_bulk_attachments(IOSurfaceColorAndSpatialKeysArgs*)`
- NO size validation in the dispatch shim
- NO IOSurfaceValueArgs format — takes a different struct type
- Potential for struct confusion if input size not validated in callee

### s_get_bulk_attachments (0xb029554)
- Takes scalar input (surface ID from +0x20 as first 4 bytes)
- Output to structureOutput (+0x58)
- Output size pointer at +0x60
- Calls `get_bulk_attachments(uint32_t, IOSurfaceColorAndSpatialKeysArgs*, uint32_t*)`

### s_gather_iosurface_data (0xb02957c)
- Checks flag byte at UserClient+0x122 (feature gate?)
- Allocates 1MB buffer (0x100000)
- Calls `gather_iosurface_data(uint64_t, OSSerialize*)`
- Complex serialization path

### s_prefetch_pages (0xb02956c)
- Scalar input only (surface ID)
- Calls `prefetch_pages(uint32_t, uint32_t)`

### Complete Dispatch Table (sMethodDescsRestricted — Sandbox-Reachable)

Decoded from kext binary via Mach-O segment mapping (chained fixup offset: +0x07004000).
Entry size: 40 bytes (IOExternalMethodDispatch2). stIn/stOut = 0xFFFFFFFF means variable size (handler validates).

| Sel | Handler | scIn | stIn | scOut | stOut | Notes |
|-----|---------|------|------|-------|-------|-------|
| 0 | s_create_surface | 1 | VAR | 0 | 3176 | Complex serialized blob |
| 1 | s_release_surface | 1 | 0 | 0 | 0 | |
| 2 | s_lock_surface | 0 | 12 | 0 | 3176 | |
| 3 | s_unlock_surface | 0 | 12 | 0 | 4 | |
| 4-8 | s_restricted | - | - | - | - | BLOCKED from sandbox |
| 9 | **s_set_value** | 0 | **VAR** | 0 | 4 | OSUnserializeBinary path |
| 10 | **s_get_value** | 0 | **VAR** | 0 | **VAR** | Both in+out variable |
| 11 | **s_remove_value** | 0 | **VAR** | 0 | 4 | |
| 12 | s_bind_accel | 3 | 0 | 0 | 0 | |
| 13 | s_get_limits | 0 | 0 | 0 | 40 | |
| 14 | s_inc_sfc_use_count | 2 | 0 | 0 | 0 | |
| 15 | s_dec_sfc_use_count | 2 | 0 | 0 | 0 | |
| 16-19 | s_restricted | - | - | - | - | BLOCKED |
| 20 | s_set_purgeable | 2 | 0 | 1 | 0 | |
| 21-22 | s_restricted | - | - | - | - | BLOCKED |
| 23 | s_is_tiled | 1 | 0 | 1 | 0 | |
| 24-26 | s_restricted | - | - | - | - | BLOCKED |
| 27 | s_set_bulk_attachments | 0 | 160 | 0 | 0 | Fixed 160 bytes, bitmask at +0x90 |
| 28-30 | s_restricted | - | - | - | - | BLOCKED |
| 31 | s_set_cmp_tile_data | 3 | 0 | 0 | 0 | |
| 32 | s_get_graphics_comm | 0 | 0 | 1 | 0 | |
| 33 | s_restricted | - | - | - | - | BLOCKED |
| 34 | s_lookup_surface_port | 1 | 0 | 0 | 3176 | |
| 35 | s_create_port | 2 | 0 | 1 | 0 | |
| 36 | s_create_shared_event | 1 | 0 | 2 | 0 | |
| 37 | s_signal_shared_event | 2 | 0 | 0 | 0 | |
| 38 | s_query_shared_event | 1 | 0 | 4 | 0 | |
| 39 | s_notify_shared_event | 5 | 0 | 0 | 0 | |
| 40 | s_add_event_port | 0 | 0 | 0 | 0 | fl=0x1 |
| 41 | s_remove_event_port | 1 | 0 | 0 | 0 | |
| 42 | s_signal_event_op | 4 | 0 | 0 | 0 | |
| 43-46 | s_restricted | - | - | - | - | BLOCKED |
| 47 | s_set_ownership_id | 4 | 0 | 0 | 0 | |
| 48 | s_wait_shared_event | 3 | 0 | 0 | 0 | |
| 49-52 | s_restricted | - | - | - | - | BLOCKED |
| 53 | **s_set_data_property** | 2 | **VAR** | 0 | 0 | Raw bytes, max 1024, key 0-5 |
| 54 | **s_get_data_property** | 2 | 0 | 2 | **VAR** | Returns raw bytes |
| 55 | s_clear_data_properties | 1 | 0 | 0 | 0 | |
| 56 | s_invalidate_surface | 1 | 0 | 0 | 0 | |
| 57 | **s_set_cv_bridged_keys** | 0 | **VAR** | 0 | 0 | IOSurfaceValueArgs+OSUnserializeBinary |
| 58 | s_remove_cv_bridged | 1 | 0 | 1 | 0 | |
| 59 | s_remove_bulk_attach | 2 | 0 | 0 | 0 | |
| 60 | s_append_transaction | 4 | 0 | 0 | 0 | |
| 61 | s_query_transaction | 5 | 0 | 3 | 0 | |
| 62 | s_prune_transaction | 1 | 0 | 0 | 0 | |

### Deep Analysis: s_set_data_property / s_get_data_property

**IOSurface::setDataProperty(key, size, data)** at 0xfffffe000b01a818:
- Key validation: `key <= 5` (6 slots)
- Size validation: `size <= 0x400` (1024 bytes max)
- Data layout: 6 slots at `self+0x1b0`, each 16 bytes (ptr + size)
- Flow: lock → free old → kalloc(size) → memcpy(new, data, size) → update bitmask → unlock
- **Assessment: CLEAN** — no overflow, no truncation, proper alloc/free matching

**IOSurface::getDataProperty(key, max_size, &actual_size, output_buf)** at 0xfffffe000b01a960:
- Same key/bounds validation
- If max_size < stored_size: returns kIOReturnNoSpace WITHOUT copying
- Copies stored_size bytes (kernel-controlled), not max_size (user-controlled)
- **Assessment: CLEAN** — proper size check, no info leak

### Key Attack Vectors Identified (Updated)
1. **s_create_surface (sel[0])**: Complex serialized binary parsing, variable-size input — historically the richest target
2. **s_set_value / s_get_value (sel[9,10])**: OSUnserializeBinary path — in fuzzing harness, deeply explored
3. **s_set_cv_bridged_keys (sel[57])**: Same IOSurfaceValueArgs format, variable input
4. **Object reference (kOSSerializeObject)**: Shared references in parsed object graph — lifetime/UAF
5. **Dictionary key type confusion**: Parser accepts non-symbol keys with OSDynamicCast
6. ~~s_set_data_property~~: Analyzed, clean (key≤5, size≤1024, proper validation)
7. ~~s_set_bulk_attachments~~: Fixed 160 bytes, IOKit enforces size at dispatch

---

### Deep Analysis: s_create_surface (Selector 0) — The Big One

#### Outer dispatch: `s_create_surface` (0xfffffe000b028658, ~504 bytes)
- Loads scalarInput[0] from args+0x20, checks high 32 bits == 0
- Two paths: IOMemoryDescriptor (args+0x40) or inline structureInput (args+0x30)
- For descriptor path: PAC-auth vtable call at +0x228 with w1=0x1000 (OSUnserializeBinary, max 4096)
- For inline path: loads structureInput + structureInputSize, checks both non-null/non-zero
- Calls `create_surface(inputData, scalarInput[0], outputStruct, outputSize, &actualSize)`

#### Middle layer: `create_surface` (0xfffffe000b02adb0, ~1300 bytes)
- **Surface count limit**: `self+0x128 >= 0x4000` → max 16384 surfaces
- Calls `OSUnserializeBinary(data, size, 0)` → returns OSDictionary (x20)
- If scalarInput[0] != 0: `retainSurface(surfaceID)` — reopening existing surface
- **Memory pool resolution**: `getMemoryPoolBunch()` → `getPool(poolID)` → `taskCanUsePool(task)` — sandbox boundary
- **THE KEY CALL**: `create_surface_internal(task, dict, existing_surface)` at 0xfffffe000b023830

#### Core function: `IOSurface::init` (0xfffffe000b00a544, **5835 instructions**)
This is where the real parsing happens. The OSDictionary from deserialization is walked key-by-key.

**Property keys parsed** (100+ keys identified from string table):

Arithmetic-intensive keys (integer overflow candidates):
- `IOSurfaceAllocSize`, `IOSurfaceWidth`, `IOSurfaceHeight`
- `IOSurfaceBytesPerRow`, `IOSurfaceBytesPerElement`, `IOSurfaceBitsPerBlock`
- `IOSurfaceElementWidth`, `IOSurfaceElementHeight`
- `IOSurfaceSliceCount`, `IOSurfaceOffset`
- `IOSurfacePlane*` (Width, Height, BytesPerRow, BytesPerElement, Offset, Size)

Compression tile math (complex, historically buggy):
- `IOSurfacePlaneCompressionType`, `IOSurfacePlaneCompressedTileWidth/Height`
- `IOSurfacePlaneBytesPerCompressedTileHeader`
- `IOSurfacePlaneCompressedTileDataRegionOffset`
- `IOSurfacePlaneCompressedTileHeaderRegionOffset`
- `IOSurfacePlaneWidthInCompressedTiles`, `IOSurfacePlaneHeightInCompressedTiles`
- `IOSurfacePlaneBytesPerRowOfCompressedTileHeaderGroups`
- `IOSurfacePlaneHTPCPredictionSelector`, `IOSurfacePlaneHTPCVerticalHeaderGroupingMode`

Memory management:
- `IOSurfaceMemoryPoolSize`, `IOSurfaceMemoryRegion`, `IOSurfaceMemoryTag`
- `IOSurfaceAddress`, `IOSurfaceAddressRanges`, `IOSurfaceAddressFormat`
- `IOSurfaceHostOnly`, `IOSurfaceSysMemOnly`, `IOSurfacePreallocPages`

**Known overflow checks** (from error strings — devs KNOW these overflow):
```
"IOSurface: aligned allocation size overflow"
"IOSurface: aligned height calculation overflow"
"IOSurface: allocation size overflow"
"IOSurface: buffer required width in bytes overflow"
"IOSurface: buffer width overflow"
"IOSurface: bytesPerRow calculation overflow"
"IOSurface: buffer allocation size is too small to cover valid image area of plane %d"
```

The question is: **are ALL overflow paths caught?** With 5835 instructions and 100+ keys,
the arithmetic validation is extensive but may have gaps, especially in:
1. **Compressed tile math** — many interacting dimensions (tile w/h × tile count × header size)
2. **Multi-plane layouts** — plane offset + plane size calculations across N planes
3. **HTPC paths** — prediction selector + vertical header grouping mode interactions
4. **Superbuffer allocation** — `IOSurfaceAllocateFromSuperbuffer` path

#### LEAD: 32-bit Integer Overflow in Compression Footprint Calculation

**Location:** `IOSurface::init` at `0xfffffe000b00c100-0xfffffe000b00c10c`

**Disassembly (from parse_properties+0x1578):**
```asm
; Context: this is the IOSurfacePlaneCompressionFootprint calculation path
; Reached when IOSurfacePlaneCompressionType is set and footprint is user-provided
0xfffffe000b00c0f8: d360fd09     lsr  x9, x8, #32          ; check if footprint fits 32 bits
0xfffffe000b00c0fc: b500ade9     cbnz x9, 0xd6b8           ; error if > 32 bits (good)
0xfffffe000b00c100: 2942ab69     ldp  w9, w10, [x27, #0x14] ; w9=height_in_tiles, w10=bytesPerElement(?)
0xfffffe000b00c104: 1b097d49     mul  w9, w10, w9           ; *** 32-BIT multiply, NO overflow check ***
0xfffffe000b00c108: b9402f6a     ldr  w10, [x27, #0x2c]    ; w10=anotherDimension
0xfffffe000b00c10c: 1b0a7d29     mul  w9, w9, w10           ; *** 32-BIT multiply again, NO overflow check ***
0xfffffe000b00c110: eb09011f     cmp  x8, x9                ; compare footprint vs computed minimum
0xfffffe000b00c114: ...          movi v0, #0
0xfffffe000b00c118: 5400b163     b.lo 0xd744               ; error if footprint < minimum
```

**Analysis:**
- The code loads two values from the plane descriptor struct at `[x27, #0x14]` and `[x27, #0x2c]`
- These are likely `heightInTiles` and some other plane dimension
- **Both multiplications use `mul w9, ...` (32-bit)** with NO `umulh` overflow check
- Compare this to every other multiplication in the function which uses `umulh` + `cbnz` pattern
- If the product of these three values exceeds 2^32, it silently wraps to a small value
- The subsequent `cmp x8, x9` then compares the user-provided footprint against this
  wrapped minimum — if wrapping makes `w9` small, ANY footprint value passes the check
- This could allow an undersized compression footprint allocation, leading to later
  heap buffer overflow when tile data is written into the undersized buffer

**Triggering conditions:**
- Need `IOSurfacePlaneCompressionType` set (enters compression path)
- Need `IOSurfacePlaneCompressionFootprint` as explicit uint64 value
- Need `heightInTiles` and the other dimension values whose product exceeds 2^32
- Specifically: values at `[x27, #0x14]` * `[x27]` * `[x27, #0x2c]` must overflow 32 bits

**Severity: HIGH (if reachable from sandbox)**
- This is exactly the kind of gap the overflow checking missed
- The devs caught every other overflow with `umulh` but used 32-bit `mul` here
- The compressed tile path is exercised by IOSurface creation with compression enabled

**Next steps:**
~~1. Confirm which IOSurface keys map to `[x27, #0x14]` and `[x27, #0x2c]`~~ **DONE**
~~2. Build a targeted PoC that sets those specific values to trigger the wrap~~ **DONE**
~~3. Test on-device whether the wrapped minimum bypasses the size check~~ **DONE — CONFIRMED**
4. Determine if subsequent code writes beyond the allocated buffer — **IN PROGRESS**

#### Call chain summary
```
s_create_surface (dispatch, 504 bytes)
  → create_surface (pool + permissions, 1300 bytes)
    → create_surface_internal (alloc + init, 400 bytes)
      → IOSurface::init (THE BIG ONE — 5835 instructions, 100+ keys)
        → register_surface
```

---

## CONFIRMED VULNERABILITY: 32-bit Integer Overflow in Compressed Tile Validation

**Status: CONFIRMED on macOS 27.0 / M1 Max — December 2026**

### Vulnerable Code

Location: `IOSurface::init` (parse_properties) at kext offset `+0xc100` to `+0xc120`

```asm
; x8 = IOSurfacePlaneDataRegionBytesPerSlice (user-supplied footprint)
; Already verified: x8 fits in 32 bits (lsr x9, x8, #32; cbnz x9, error)

0xc100: ldp  w9, w10, [x27, #0x14]   ; w9 = WidthInCompressedTiles
                                       ; w10 = HeightInCompressedTiles
0xc104: mul  w9, w10, w9              ; *** 32-BIT multiply, NO overflow check ***
0xc108: ldr  w10, [x27, #0x2c]        ; w10 = BytesPerTileData
0xc10c: mul  w9, w9, w10              ; *** 32-BIT multiply, NO overflow check ***
0xc110: cmp  x8, x9                   ; compare footprint vs TRUNCATED product
0xc118: b.lo error                    ; reject if footprint < truncated minimum
0xc120: str  w8, [x27, #0x34]         ; store footprint — PASSED with small value
```

### Gate Condition

The vulnerable code is guarded by:
```asm
0xc0d0: cmp w8, #2                    ; w8 = IOSurfaceSliceCount (from [x19, #0x3d0])
0xc0d4: b.lo skip_compression_validation
```

`IOSurfaceSliceCount` is freely settable from userspace. Any value >= 2 reaches the vulnerable path.

### Property Key Mapping (Confirmed)

| Struct Offset | IOSurface Property Key | Role |
|---------------|----------------------|------|
| [x27, #0x14] | IOSurfacePlaneWidthInCompressedTiles | Multiplied (32-bit) |
| [x27, #0x18] | IOSurfacePlaneHeightInCompressedTiles | Multiplied (32-bit) |
| [x27, #0x2c] | IOSurfacePlaneBytesPerTileData | Multiplied (32-bit) |
| [x27, #0x34] | IOSurfacePlaneDataRegionBytesPerSlice | Stored (user value) |
| [x19, #0x3d0] | IOSurfaceSliceCount | Gate (>= 2) |

### Confirmed Test Results

**Test A — Undersized allocation:**
```
tilesW=65536 tilesH=65537 bpt=1 footprint=65536
32-bit: (65536 * 65537) wraps to 0x00010000 (65536)
64-bit: 4,295,032,832
Surface CREATED: allocSize=262144 (confirmed on first run)
                 allocSize=16384  (confirmed on subsequent runs)
*** UNDERSIZED: 4,294,770,688+ byte gap ***
```

**Test B — Zero-wrapped validation:**
```
tilesW=0x10000 tilesH=0x10000 bpt=1 footprint=1
32-bit: (0x10000 * 0x10000) wraps to 0x00000000
cmp 1, 0 → passes (ANY footprint value works)
Surface CREATED: allocSize=16384
*** ANY footprint passes validation ***
```

**Test C — Large tile count:**
```
tilesW=1024 tilesH=4194305 bpt=1 footprint=1024
32-bit: (1024 * 4194305) wraps to 0x00000400 (1024)
64-bit: 4,294,968,320
Surface CREATED: allocSize=16384
*** UNDERSIZED: 4,294,951,936 byte gap ***
```

### Mapping Probe Results

The userspace mapping (via IOSurfaceLock/GetBaseAddress) is bounded to the actual
allocation size — reads past allocSize fault (SIGSEGV/SIGBUS). This means direct
userspace exploitation via the mapped region is not possible.

However:
- The kernel stores the **full** (non-truncated) tile dimensions in the plane descriptor
- `setAllocSize` stores a **uint32_t** at `[self + 0x90]`
- `setCompressedTileDataRegionMemoryUsedOfPlane` writes to a plane-indexed array without
  validating that the "used" value is <= allocSize

### Exploitation Path: GPU/Compositor

The primary exploitation target is **GPU driver code** that processes compressed surfaces.
When a surface with compressed tile metadata is submitted for rendering or compositing:
1. The GPU driver reads `WidthInCompressedTiles` and `HeightInCompressedTiles` from the plane descriptor
2. Computes `numTiles = width * height` (likely using 64-bit arithmetic)
3. Sets up DMA operations sized by `numTiles * bytesPerTile`
4. DMA reads/writes past the actual allocation → **kernel heap corruption**

This is reachable from a sandboxed app because IOSurface surfaces can be passed to
the compositor (WindowServer/Quartz) for display.

### Files

- `iosurface_overflow_poc.c` — Clean minimal PoC with 4 test cases + control
- `map_overflow_probe.c` / `map_overflow_probe2.c` — Mapping boundary probes (on MacBook)
- `iokit_map_probe.c` — Raw IOKit mapping + s_set_cmp_tile_data_used_of_plane probe
- `slice_probe.c` — Original discovery probe (on MacBook at `/tmp/kernel_parser_fuzz/`)

### Next Steps

1. **Disassemble AGX/GPU tile data read path** to confirm kernel-side OOB access
2. **Test on iOS 27 devices** (iPad mini A17 Pro, iPhone Duo A20 Pro)
3. **Prepare Apple Security Bounty report** — this is a confirmed kernel heap underallocation
4. **Determine if the surface can be submitted to WindowServer** to trigger GPU-side corruption
