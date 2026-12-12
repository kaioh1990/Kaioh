/*
 * Structure-Aware OSUnserializeBinary Mutator + Fuzzer
 * =====================================================
 *
 * This generates valid OSUnserializeBinary blobs that pass the kernel's
 * signature and type-tag validation, then mutates the VALUES to explore
 * deep code paths in IOSurface::init (parse_properties).
 *
 * The binary format (from XNU's OSUnserializeBinary.cpp):
 *   [4 bytes] signature: 0x000000D3 (normal) or 0x000000D4 (indexed)
 *   [4 bytes] per entry: type_tag | collection_bit | length/value
 *
 * Type tags (upper byte of each 32-bit word):
 *   0x01000000 = kOSSerializeDictionary  (length = entry count / 2)
 *   0x02000000 = kOSSerializeArray       (length = entry count)
 *   0x04000000 = kOSSerializeSet         (length = entry count)
 *   0x08000000 = kOSSerializeNumber      (length = byte width: 1,2,4,8)
 *   0x08000000 = kOSSerializeSymbol      (length = string length incl NUL)
 *   0x08000000 = kOSSerializeString      (same value as Symbol, context-dependent)
 *   0x09000000 = kOSSerializeData        (length = byte count)
 *   0x0a000000 = kOSSerializeBoolean     (length = 0 or 1)
 *   0x0b000000 = kOSSerializeObject      (length = back-reference index)
 *   0x80000000 = kOSSerializeEndCollecton (OR'd with last entry of a collection)
 *
 * Number entries always consume 8 bytes of payload after the tag.
 * String/Symbol entries consume ceil4(length) bytes.
 * Data entries consume ceil4(length) bytes.
 *
 * Build (macOS, Homebrew LLVM with fuzzer):
 *   /opt/homebrew/opt/llvm/bin/clang -g -O1 \
 *     -fsanitize=fuzzer,address \
 *     -framework IOSurface -framework CoreFoundation \
 *     -o osunserialize_binary_fuzz osunserialize_binary_mutator.c
 *
 * Run:
 *   mkdir -p corpus_binary seeds_binary
 *   # Generate seed corpus:
 *   ./osunserialize_binary_fuzz --generate-seeds seeds_binary
 *   # Fuzz:
 *   ./osunserialize_binary_fuzz seeds_binary corpus_binary \
 *     -max_len=4096 -timeout=5 -jobs=4
 *
 * Authorized security research on owned devices.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <mach/mach.h>

#ifdef __APPLE__
#include <IOSurface/IOSurface.h>
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#endif

/* OSUnserializeBinary constants from XNU */
#define kOSSerializeBinarySignature     0x000000D3
#define kOSSerializeIndexedSignature    0x000000D4

/* Correct values from XNU libkern/OSSerializeBinary.h */
#define kOSSerializeTypeMask            0x7F000000U
#define kOSSerializeDictionary          0x01000000U
#define kOSSerializeArray               0x02000000U
#define kOSSerializeSet                 0x03000000U
#define kOSSerializeNumber              0x04000000U
#define kOSSerializeSymbol              0x08000000U
#define kOSSerializeString              0x09000000U
#define kOSSerializeData                0x0a000000U
#define kOSSerializeBoolean             0x0b000000U
#define kOSSerializeObject              0x0c000000U
#define kOSSerializeEndCollecton        0x80000000U

#define kOSSerializeDataMask            0x00FFFFFF

/* ---- Blob builder ---- */

typedef struct {
    uint8_t *buf;
    size_t   len;
    size_t   cap;
} Blob;

static void blob_init(Blob *b, size_t cap) {
    b->buf = malloc(cap);
    b->len = 0;
    b->cap = cap;
}

static void blob_free(Blob *b) {
    free(b->buf);
    b->buf = NULL;
    b->len = b->cap = 0;
}

static void blob_ensure(Blob *b, size_t need) {
    while (b->len + need > b->cap) {
        b->cap *= 2;
        b->buf = realloc(b->buf, b->cap);
    }
}

static void blob_u32(Blob *b, uint32_t v) {
    blob_ensure(b, 4);
    memcpy(b->buf + b->len, &v, 4);
    b->len += 4;
}

static void blob_bytes(Blob *b, const void *data, size_t n) {
    size_t padded = (n + 3) & ~3u;
    blob_ensure(b, padded);
    memcpy(b->buf + b->len, data, n);
    if (padded > n) memset(b->buf + b->len + n, 0, padded - n);
    b->len += padded;
}

static void blob_u64(Blob *b, uint64_t v) {
    blob_ensure(b, 8);
    memcpy(b->buf + b->len, &v, 8);
    b->len += 8;
}

/* ---- High-level blob construction ---- */

static void emit_signature(Blob *b) {
    blob_u32(b, kOSSerializeBinarySignature);
}

static void emit_dict_begin(Blob *b, uint32_t entry_pairs, int end_collection) {
    uint32_t tag = kOSSerializeDictionary | (entry_pairs & kOSSerializeDataMask);
    if (end_collection) tag |= kOSSerializeEndCollecton;
    blob_u32(b, tag);
}

static void emit_symbol(Blob *b, const char *s, int end_collection) {
    uint32_t slen = (uint32_t)strlen(s) + 1;
    uint32_t tag = kOSSerializeSymbol | (slen & kOSSerializeDataMask);
    if (end_collection) tag |= kOSSerializeEndCollecton;
    blob_u32(b, tag);
    blob_bytes(b, s, slen);
}

static void emit_number(Blob *b, uint64_t val, uint32_t byte_width, int end_collection) {
    uint32_t tag = kOSSerializeNumber | (byte_width & kOSSerializeDataMask);
    if (end_collection) tag |= kOSSerializeEndCollecton;
    blob_u32(b, tag);
    blob_u64(b, val);
}

static void emit_string(Blob *b, const char *s, int end_collection) {
    uint32_t slen = (uint32_t)strlen(s) + 1;
    uint32_t tag = kOSSerializeString | (slen & kOSSerializeDataMask);
    if (end_collection) tag |= kOSSerializeEndCollecton;
    blob_u32(b, tag);
    blob_bytes(b, s, slen);
}

static void emit_data(Blob *b, const void *data, uint32_t len, int end_collection) {
    uint32_t tag = kOSSerializeData | (len & kOSSerializeDataMask);
    if (end_collection) tag |= kOSSerializeEndCollecton;
    blob_u32(b, tag);
    blob_bytes(b, data, len);
}

static void emit_boolean(Blob *b, int val, int end_collection) {
    uint32_t tag = kOSSerializeBoolean | (val ? 1 : 0);
    if (end_collection) tag |= kOSSerializeEndCollecton;
    blob_u32(b, tag);
}

/* ---- IOSurface creation dictionary seeds ---- */

/*
 * Build a valid IOSurface creation dictionary as OSUnserializeBinary.
 * This is what IOSurfaceCreate sends through IOConnectCallMethod selector 0.
 */
static void build_basic_surface_blob(Blob *b, int width, int height, int bpe, uint32_t pf) {
    emit_signature(b);
    emit_dict_begin(b, 4, 0);  /* 4 key-value pairs */

    emit_symbol(b, "IOSurfaceWidth", 0);
    emit_number(b, width, 4, 0);

    emit_symbol(b, "IOSurfaceHeight", 0);
    emit_number(b, height, 4, 0);

    emit_symbol(b, "IOSurfaceBytesPerElement", 0);
    emit_number(b, bpe, 4, 0);

    emit_symbol(b, "IOSurfacePixelFormat", 0);
    emit_number(b, pf, 4, kOSSerializeEndCollecton);
}

/*
 * Build the overflow-triggering surface creation dictionary.
 * This includes SliceCount and compressed tile parameters.
 */
static void build_overflow_surface_blob(Blob *b, int tilesW, int tilesH, int bpt,
                                         long long footprint, int sliceCount) {
    emit_signature(b);
    /* Main dict: 5 props + 1 PlaneInfo array */
    emit_dict_begin(b, 6, 0);

    emit_symbol(b, "IOSurfaceWidth", 0);
    emit_number(b, 64, 4, 0);

    emit_symbol(b, "IOSurfaceHeight", 0);
    emit_number(b, 64, 4, 0);

    emit_symbol(b, "IOSurfaceBytesPerElement", 0);
    emit_number(b, 4, 4, 0);

    emit_symbol(b, "IOSurfacePixelFormat", 0);
    emit_number(b, 0x42475241, 4, 0);  /* BGRA */

    emit_symbol(b, "IOSurfaceSliceCount", 0);
    emit_number(b, sliceCount, 4, 0);

    /* PlaneInfo array with 1 plane dict */
    emit_symbol(b, "IOSurfacePlaneInfo", 0);
    emit_dict_begin(b, 0, 0);  /* array wrapper */

    /* Plane dict (nested) — the compressed tile fields */
    emit_dict_begin(b, 7, 0);

    emit_symbol(b, "IOSurfacePlaneWidth", 0);
    emit_number(b, 64, 4, 0);

    emit_symbol(b, "IOSurfacePlaneHeight", 0);
    emit_number(b, 64, 4, 0);

    emit_symbol(b, "IOSurfacePlaneBytesPerElement", 0);
    emit_number(b, 4, 4, 0);

    emit_symbol(b, "IOSurfacePlaneWidthInCompressedTiles", 0);
    emit_number(b, tilesW, 4, 0);

    emit_symbol(b, "IOSurfacePlaneHeightInCompressedTiles", 0);
    emit_number(b, tilesH, 4, 0);

    emit_symbol(b, "IOSurfacePlaneBytesPerTileData", 0);
    emit_number(b, bpt, 4, 0);

    emit_symbol(b, "IOSurfacePlaneDataRegionBytesPerSlice", 0);
    emit_number(b, footprint, 8, kOSSerializeEndCollecton);
}

/*
 * Build a set_value blob: IOSurfaceValueArgs header + serialized key-value.
 */
static void build_set_value_blob(Blob *b, uint32_t surface_id,
                                  const char *key, uint64_t value) {
    /* IOSurfaceValueArgs: surface_id(4) + field1(4) + field2(4) + serialized_data */
    uint32_t header[3] = { surface_id, 0, 0 };
    blob_bytes(b, header, 12);

    /* Now the OSUnserializeBinary payload */
    emit_signature(b);
    emit_dict_begin(b, 1, 0);
    emit_symbol(b, key, 0);
    emit_number(b, value, 8, kOSSerializeEndCollecton);
}

/* ---- IOKit interface for live fuzzing ---- */

#ifdef __APPLE__

static io_connect_t g_conn = 0;
static uint32_t     g_surface_id = 0;

static int open_iosurface_connection(void) {
    io_service_t svc = IOServiceGetMatchingService(
        kIOMainPortDefault, IOServiceMatching("IOSurfaceRoot"));
    if (!svc) return -1;
    kern_return_t kr = IOServiceOpen(svc, mach_task_self(), 0, &g_conn);
    IOObjectRelease(svc);
    return (kr == KERN_SUCCESS) ? 0 : -1;
}

static void cf_set_int(CFMutableDictionaryRef d, const char *key, int val) {
    CFStringRef k = CFStringCreateWithCString(NULL, key, kCFStringEncodingUTF8);
    CFNumberRef v = CFNumberCreate(NULL, kCFNumberIntType, &val);
    CFDictionarySetValue(d, k, v);
    CFRelease(k); CFRelease(v);
}

static uint32_t create_base_surface(void) {
    if (!g_conn && open_iosurface_connection() < 0) return 0;

    CFMutableDictionaryRef props = CFDictionaryCreateMutable(
        NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    cf_set_int(props, "IOSurfaceWidth", 64);
    cf_set_int(props, "IOSurfaceHeight", 64);
    cf_set_int(props, "IOSurfaceBytesPerElement", 4);
    cf_set_int(props, "IOSurfacePixelFormat", 0x42475241);
    IOSurfaceRef surf = IOSurfaceCreate(props);
    CFRelease(props);
    if (!surf) return 0;
    uint32_t sid = IOSurfaceGetID(surf);
    CFRelease(surf);
    return sid;
}

/*
 * Send raw OSUnserializeBinary blob to IOSurface external method.
 * selector: 0 = create_surface, 9 = set_value, 53 = set_data_property
 */
static kern_return_t send_raw_blob(uint32_t selector,
                                    const void *input, size_t input_size,
                                    void *output, size_t *output_size) {
    if (!g_conn && open_iosurface_connection() < 0) return KERN_FAILURE;

    uint64_t scalar_out[16] = {0};
    uint32_t scalar_out_cnt = 16;

    return IOConnectCallMethod(
        g_conn,
        selector,
        NULL, 0,                        /* scalar input */
        input, input_size,              /* struct input */
        scalar_out, &scalar_out_cnt,    /* scalar output */
        output, output_size             /* struct output */
    );
}

/*
 * Send a set_value call with a raw serialized blob.
 * Wraps the blob in IOSurfaceValueArgs header.
 */
static kern_return_t send_set_value(uint32_t surface_id,
                                     const uint8_t *serial_data, size_t serial_len) {
    size_t total = 12 + serial_len;
    uint8_t *buf = malloc(total);
    if (!buf) return KERN_NO_SPACE;

    /* IOSurfaceValueArgs header */
    uint32_t header[3] = { surface_id, 0, 0 };
    memcpy(buf, header, 12);
    memcpy(buf + 12, serial_data, serial_len);

    uint8_t out[64] = {0};
    size_t out_sz = sizeof(out);

    kern_return_t kr = send_raw_blob(9, buf, total, out, &out_sz);
    free(buf);
    return kr;
}

#endif /* __APPLE__ */

/* ---- libFuzzer entry point ---- */

/*
 * Custom mutator: takes fuzzer-generated data and builds a structurally
 * valid OSUnserializeBinary blob that varies the VALUES while keeping
 * the format correct. This is what gets past the parser's format
 * validation and into the actual property-handling code.
 */
static size_t custom_mutate(uint8_t *data, size_t size, size_t max_size,
                             unsigned int seed) {
    /*
     * Strategy: interpret the fuzzer's raw bytes as parameters, then
     * build a valid binary blob from them. This way libFuzzer's
     * coverage-guided mutations explore the VALUE space while we
     * guarantee structural validity.
     */
    if (size < 32) return 0;

    /* Use fuzzer bytes as parameters */
    uint32_t *params = (uint32_t *)data;
    int n_params = (int)(size / 4);

    Blob b;
    blob_init(&b, max_size);

    int mode = params[0] % 4;

    switch (mode) {
    case 0: {
        /* Mode 0: IOSurface creation dict with varying properties */
        int n_props = 4 + (params[1] % 8);  /* 4-11 properties */
        emit_signature(&b);
        emit_dict_begin(&b, n_props, 0);

        /* Always include base properties */
        emit_symbol(&b, "IOSurfaceWidth", 0);
        emit_number(&b, params[2] % 8192, 4, 0);

        emit_symbol(&b, "IOSurfaceHeight", 0);
        emit_number(&b, params[3] % 8192, 4, 0);

        emit_symbol(&b, "IOSurfaceBytesPerElement", 0);
        emit_number(&b, 1 + (params[4] % 16), 4, 0);

        emit_symbol(&b, "IOSurfacePixelFormat", 0);
        emit_number(&b, params[5], 4, 0);

        /* Optionally add overflow-triggering fields */
        if (n_props >= 5 && n_params > 6) {
            emit_symbol(&b, "IOSurfaceSliceCount", 0);
            emit_number(&b, params[6] % 16, 4, 0);
        }
        if (n_props >= 6 && n_params > 7) {
            emit_symbol(&b, "IOSurfaceAllocSize", 0);
            emit_number(&b, params[7], 8, 0);
        }
        if (n_props >= 7 && n_params > 8) {
            emit_symbol(&b, "IOSurfaceCacheMode", 0);
            emit_number(&b, params[8] % 4, 4, 0);
        }
        if (n_props >= 8 && n_params > 9) {
            emit_symbol(&b, "IOSurfaceIsGlobal", 0);
            emit_boolean(&b, params[9] & 1, 0);
        }
        /* Last property ends collection */
        if (n_props >= 9 && n_params > 10) {
            emit_symbol(&b, "IOSurfaceOffset", 0);
            emit_number(&b, params[10], 8, kOSSerializeEndCollecton);
        } else {
            /* Fix up: re-emit last with EndCollecton bit */
            /* Simple approach: just add a terminator */
            emit_symbol(&b, "IOSurfaceNonPurgeable", 0);
            emit_boolean(&b, 0, kOSSerializeEndCollecton);
        }
        break;
    }

    case 1: {
        /* Mode 1: Compressed tile surface (overflow exploration) */
        emit_signature(&b);
        emit_dict_begin(&b, 6, 0);

        emit_symbol(&b, "IOSurfaceWidth", 0);
        emit_number(&b, 1 + (params[2] % 4096), 4, 0);

        emit_symbol(&b, "IOSurfaceHeight", 0);
        emit_number(&b, 1 + (params[3] % 4096), 4, 0);

        emit_symbol(&b, "IOSurfaceBytesPerElement", 0);
        emit_number(&b, 1 + (params[4] % 16), 4, 0);

        emit_symbol(&b, "IOSurfacePixelFormat", 0);
        emit_number(&b, params[5], 4, 0);

        emit_symbol(&b, "IOSurfaceSliceCount", 0);
        emit_number(&b, 2 + (params[6] % 14), 4, 0);  /* always >= 2 */

        /* PlaneInfo — this is an Array of Dicts in OSUnserializeBinary */
        emit_symbol(&b, "IOSurfacePlaneInfo", 0);

        int n_planes = 1 + (params[7] % 4);  /* 1-4 planes */
        /* Array of plane dicts */
        uint32_t arr_tag = kOSSerializeArray | (n_planes & kOSSerializeDataMask);
        blob_u32(&b, arr_tag);

        for (int p = 0; p < n_planes && (8 + p * 8) < n_params; p++) {
            int pidx = 8 + p * 8;
            int is_last_plane = (p == n_planes - 1);

            emit_dict_begin(&b, 7, 0);

            emit_symbol(&b, "IOSurfacePlaneWidth", 0);
            emit_number(&b, 1 + (params[pidx] % 4096), 4, 0);

            emit_symbol(&b, "IOSurfacePlaneHeight", 0);
            emit_number(&b, 1 + (params[pidx+1 < n_params ? pidx+1 : pidx] % 4096), 4, 0);

            emit_symbol(&b, "IOSurfacePlaneBytesPerElement", 0);
            emit_number(&b, 1 + (params[pidx+2 < n_params ? pidx+2 : pidx] % 16), 4, 0);

            emit_symbol(&b, "IOSurfacePlaneWidthInCompressedTiles", 0);
            emit_number(&b, params[pidx+3 < n_params ? pidx+3 : pidx], 4, 0);

            emit_symbol(&b, "IOSurfacePlaneHeightInCompressedTiles", 0);
            emit_number(&b, params[pidx+4 < n_params ? pidx+4 : pidx], 4, 0);

            emit_symbol(&b, "IOSurfacePlaneBytesPerTileData", 0);
            emit_number(&b, params[pidx+5 < n_params ? pidx+5 : pidx], 4, 0);

            emit_symbol(&b, "IOSurfacePlaneDataRegionBytesPerSlice", 0);
            uint64_t fp = ((uint64_t)params[pidx+6 < n_params ? pidx+6 : pidx] << 32) |
                          params[pidx+7 < n_params ? pidx+7 : pidx];
            emit_number(&b, fp, 8, is_last_plane ? kOSSerializeEndCollecton : 0);
        }
        break;
    }

    case 2: {
        /* Mode 2: set_value payload — varied key names and value types */
        static const char *interesting_keys[] = {
            "IOSurfaceValues", "SurfaceSize", "SurfaceAllocSize",
            "address", "alloc", "plane0", "tile", "compressed",
            "IOSurfaceAllocSize", "IOSurfacePurgeWhenNotInUse",
            "IOSurfacePlaneBase", "IOSurfaceOffset",
        };
        int n_keys = sizeof(interesting_keys) / sizeof(interesting_keys[0]);

        emit_signature(&b);
        int n_entries = 1 + (params[1] % 4);
        emit_dict_begin(&b, n_entries, 0);

        for (int i = 0; i < n_entries && (2 + i * 2) < n_params; i++) {
            int is_last = (i == n_entries - 1);
            const char *key = interesting_keys[params[2 + i*2] % n_keys];
            emit_symbol(&b, key, 0);

            int val_type = params[3 + i*2] % 4;
            switch (val_type) {
            case 0:
                emit_number(&b, params[3 + i*2], 8, is_last ? kOSSerializeEndCollecton : 0);
                break;
            case 1:
                emit_number(&b, params[3 + i*2], 4, is_last ? kOSSerializeEndCollecton : 0);
                break;
            case 2:
                emit_boolean(&b, params[3 + i*2] & 1, is_last ? kOSSerializeEndCollecton : 0);
                break;
            case 3: {
                uint8_t small_data[8];
                memcpy(small_data, &params[3 + i*2], sizeof(uint32_t));
                emit_data(&b, small_data, 4 + (params[3 + i*2] % 5),
                          is_last ? kOSSerializeEndCollecton : 0);
                break;
            }
            }
        }
        break;
    }

    case 3: {
        /* Mode 3: Freeform — fuzzer controls type tags directly.
         * We still enforce the signature and basic tag structure
         * but let the fuzzer pick types and lengths.
         */
        emit_signature(&b);

        /* Root collection */
        uint32_t root_type = (params[1] % 3);  /* dict, array, or set */
        uint32_t root_tag;
        int root_count = 1 + (params[2] % 8);
        switch (root_type) {
        case 0: root_tag = kOSSerializeDictionary | root_count; break;
        case 1: root_tag = kOSSerializeArray | root_count; break;
        default: root_tag = kOSSerializeSet | root_count; break;
        }
        blob_u32(&b, root_tag);

        int entries_emitted = 0;
        int max_entries = root_count * (root_type == 0 ? 2 : 1);

        for (int i = 0; i < max_entries && (3 + i * 3) < n_params; i++) {
            int is_last = (i == max_entries - 1);
            int entry_type = params[3 + i*3] % 6;

            /* For dicts, odd entries must be values, even must be keys (symbols) */
            if (root_type == 0 && (entries_emitted % 2) == 0) {
                /* Must emit a symbol for the key */
                char keybuf[32];
                snprintf(keybuf, sizeof(keybuf), "k%u", params[3 + i*3]);
                emit_symbol(&b, keybuf, is_last ? kOSSerializeEndCollecton : 0);
            } else {
                switch (entry_type) {
                case 0:
                    emit_number(&b, params[4 + i*3 < n_params ? 4 + i*3 : 3 + i*3],
                                1 << (params[5 + i*3 < n_params ? 5 + i*3 : 3 + i*3] % 4),
                                is_last ? kOSSerializeEndCollecton : 0);
                    break;
                case 1:
                    emit_boolean(&b, params[4 + i*3 < n_params ? 4 + i*3 : 3 + i*3] & 1,
                                 is_last ? kOSSerializeEndCollecton : 0);
                    break;
                case 2: {
                    char sbuf[16];
                    snprintf(sbuf, sizeof(sbuf), "s%u", params[4 + i*3 < n_params ? 4 + i*3 : 3 + i*3] % 1000);
                    emit_string(&b, sbuf, is_last ? kOSSerializeEndCollecton : 0);
                    break;
                }
                case 3: {
                    uint8_t dbuf[16];
                    uint32_t dlen = 1 + (params[4 + i*3 < n_params ? 4 + i*3 : 3 + i*3] % 15);
                    memset(dbuf, (uint8_t)(params[5 + i*3 < n_params ? 5 + i*3 : 3 + i*3]), dlen);
                    emit_data(&b, dbuf, dlen, is_last ? kOSSerializeEndCollecton : 0);
                    break;
                }
                default:
                    emit_number(&b, 0, 4, is_last ? kOSSerializeEndCollecton : 0);
                    break;
                }
            }
            entries_emitted++;
        }

        /* If we didn't emit enough, pad with end-of-collection */
        if (entries_emitted < max_entries) {
            emit_number(&b, 0, 4, kOSSerializeEndCollecton);
        }
        break;
    }
    }

    if (b.len > max_size) {
        blob_free(&b);
        return 0;
    }
    memcpy(data, b.buf, b.len);
    size_t result = b.len;
    blob_free(&b);
    return result;
}

/* libFuzzer custom mutator hook */
size_t LLVMFuzzerCustomMutator(uint8_t *data, size_t size,
                                size_t max_size, unsigned int seed) {
    return custom_mutate(data, size, max_size, seed);
}

/* ---- Seed generator ---- */

static void write_seed(const char *dir, const char *name, Blob *b) {
    char path[512];
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    FILE *f = fopen(path, "wb");
    if (f) {
        fwrite(b->buf, 1, b->len, f);
        fclose(f);
        printf("  wrote %s (%zu bytes)\n", path, b->len);
    }
}

static void generate_seeds(const char *dir) {
    printf("Generating seed corpus in %s\n", dir);

    Blob b;
    blob_init(&b, 4096);

    /* Seed 1: minimal valid surface */
    b.len = 0;
    build_basic_surface_blob(&b, 64, 64, 4, 0x42475241);
    write_seed(dir, "basic_64x64_bgra", &b);

    /* Seed 2: 1x1 surface */
    b.len = 0;
    build_basic_surface_blob(&b, 1, 1, 1, 0x20202020);
    write_seed(dir, "minimal_1x1", &b);

    /* Seed 3: large surface */
    b.len = 0;
    build_basic_surface_blob(&b, 4096, 4096, 4, 0x42475241);
    write_seed(dir, "large_4096x4096", &b);

    /* Seed 4: overflow case A — 65536 * 65537 wrap */
    b.len = 0;
    build_overflow_surface_blob(&b, 65536, 65537, 1, 65536, 2);
    write_seed(dir, "overflow_A_wrap", &b);

    /* Seed 5: overflow case B — zero wrap */
    b.len = 0;
    build_overflow_surface_blob(&b, 0x10000, 0x10000, 4096, 1, 2);
    write_seed(dir, "overflow_B_zero", &b);

    /* Seed 6: overflow case C — realistic */
    b.len = 0;
    build_overflow_surface_blob(&b, 1024, 4194305, 1, 1024, 3);
    write_seed(dir, "overflow_C_realistic", &b);

    /* Seed 7: set_value with IOSurfaceValues key */
    b.len = 0;
    build_set_value_blob(&b, 1, "IOSurfaceValues", 42);
    write_seed(dir, "set_value_values_key", &b);

    /* Seed 8: set_value with custom key */
    b.len = 0;
    build_set_value_blob(&b, 1, "CustomKey", 0xdeadbeef);
    write_seed(dir, "set_value_custom", &b);

    /* Seed 9: deep nested dict */
    b.len = 0;
    emit_signature(&b);
    emit_dict_begin(&b, 2, 0);
    emit_symbol(&b, "IOSurfaceWidth", 0);
    emit_number(&b, 64, 4, 0);
    emit_symbol(&b, "IOSurfacePlaneInfo", 0);
    /* nested array */
    uint32_t arr = kOSSerializeArray | 1;
    blob_u32(&b, arr);
    emit_dict_begin(&b, 3, 0);
    emit_symbol(&b, "IOSurfacePlaneWidth", 0);
    emit_number(&b, 64, 4, 0);
    emit_symbol(&b, "IOSurfacePlaneHeight", 0);
    emit_number(&b, 64, 4, 0);
    emit_symbol(&b, "IOSurfacePlaneBytesPerElement", 0);
    emit_number(&b, 4, 4, kOSSerializeEndCollecton);
    write_seed(dir, "nested_plane_info", &b);

    blob_free(&b);
    printf("Done. %d seeds generated.\n", 9);
}

/* ---- Main fuzzer harness ---- */

#ifdef __APPLE__

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) return 0;

    /* Check if it looks like a valid binary blob */
    uint32_t sig;
    memcpy(&sig, data, 4);
    if (sig != kOSSerializeBinarySignature && sig != kOSSerializeIndexedSignature)
        return 0;

    /* Determine target: s_create_surface (selector 0) or s_set_value (selector 9) */
    static int initialized = 0;
    if (!initialized) {
        if (open_iosurface_connection() < 0) {
            fprintf(stderr, "FATAL: cannot open IOSurface connection\n");
            return 0;
        }
        g_surface_id = create_base_surface();
        if (!g_surface_id) {
            fprintf(stderr, "FATAL: cannot create base surface\n");
            return 0;
        }
        initialized = 1;
    }

    /* If the blob starts with 12 header bytes (surface_id + 2 fields)
     * followed by binary signature, treat it as set_value input */
    if (size > 16) {
        uint32_t maybe_sig;
        memcpy(&maybe_sig, data + 12, 4);
        if (maybe_sig == kOSSerializeBinarySignature) {
            /* set_value path */
            send_set_value(g_surface_id, data + 12, size - 12);
            return 0;
        }
    }

    /* Otherwise, try as s_create_surface (selector 0) */
    uint8_t out[2048] = {0};
    size_t out_sz = sizeof(out);
    send_raw_blob(0, data, size, out, &out_sz);

    return 0;
}

#else
/* Non-Apple stub for compilation testing */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    (void)data; (void)size;
    return 0;
}
#endif

/* Standalone mode for seed generation */
int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--generate-seeds") == 0 && i + 1 < argc) {
            generate_seeds(argv[i + 1]);
            return 0;
        }
    }
    /* Fall through to libFuzzer main */
    extern int LLVMFuzzerRunDriver(int *argc, char ***argv,
        int (*cb)(const uint8_t *, size_t));
    return LLVMFuzzerRunDriver(&argc, &argv, LLVMFuzzerTestOneInput);
}
