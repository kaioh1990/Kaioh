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
