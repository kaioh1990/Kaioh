/*
 * iosurface_binary_aware_fuzz.c
 * Structure-aware fuzzer for IOSurface's sandbox-reachable selectors.
 *
 * Targets the REAL attack surface: selectors 9, 10, 11, 53, 54, 57
 * through IOConnectCallMethod with valid OSUnserializeBinary payloads.
 *
 * Build (macOS arm64e):
 *   clang -O2 -fsanitize=address,undefined,fuzzer \
 *     -framework IOKit -framework IOSurface -framework CoreFoundation \
 *     -o iosurface_binary_aware_fuzz iosurface_binary_aware_fuzz.c
 *
 * Run:
 *   mkdir -p corpus crashes
 *   ./iosurface_binary_aware_fuzz corpus/ -artifact_prefix=crashes/ \
 *     -max_len=8192 -timeout=5 -jobs=4
 */

#include <IOKit/IOKitLib.h>
#include <IOSurface/IOSurface.h>
#include <CoreFoundation/CoreFoundation.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

/* ---- OSUnserializeBinary format constants ---- */
#define kOSSerializeBinarySignature  0x000000D3
#define kOSSerializeIndexedSignature 0x000000D4

#define kOSSerializeObject       0x00000001
#define kOSSerializeEndCollection 0x00000080

#define kOSSerializeTypeMask     0x7FFFFF00
#define kOSSerializeDictionary   0x01000000
#define kOSSerializeArray        0x02000000
#define kOSSerializeSet          0x03000000
#define kOSSerializeNumber       0x04000000
#define kOSSerializeSymbol       0x08000000
#define kOSSerializeString       0x09000000
#define kOSSerializeData         0x0A000000
#define kOSSerializeBoolean      0x0B000000

/* ---- Persistent connection state ---- */
static io_connect_t g_conn = 0;
static uint32_t     g_surface_id = 0;

static int ensure_connection(void) {
    if (g_conn) return 0;

    /* Create a real IOSurface — this gives us a valid surface ID */
    CFMutableDictionaryRef props = CFDictionaryCreateMutable(
        kCFAllocatorDefault, 0,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    int w = 32, h = 32, bpr = 128, alloc = 128*32, fmt = 0x42475241; /* BGRA */
    CFNumberRef vw = CFNumberCreate(NULL, kCFNumberIntType, &w);
    CFNumberRef vh = CFNumberCreate(NULL, kCFNumberIntType, &h);
    CFNumberRef vbpr = CFNumberCreate(NULL, kCFNumberIntType, &bpr);
    CFNumberRef valloc = CFNumberCreate(NULL, kCFNumberIntType, &alloc);
    CFNumberRef vfmt = CFNumberCreate(NULL, kCFNumberIntType, &fmt);
    CFDictionarySetValue(props, CFSTR("IOSurfaceWidth"), vw);
    CFDictionarySetValue(props, CFSTR("IOSurfaceHeight"), vh);
    CFDictionarySetValue(props, CFSTR("IOSurfaceBytesPerRow"), vbpr);
    CFDictionarySetValue(props, CFSTR("IOSurfaceAllocSize"), valloc);
    CFDictionarySetValue(props, CFSTR("IOSurfacePixelFormat"), vfmt);

    IOSurfaceRef surf = IOSurfaceCreate(props);
    CFRelease(props); CFRelease(vw); CFRelease(vh);
    CFRelease(vbpr); CFRelease(valloc); CFRelease(vfmt);
    if (!surf) return -1;

    g_surface_id = IOSurfaceGetID(surf);

    /* Get the IOKit connection from the IOSurface service */
    io_service_t service = IOServiceGetMatchingService(
        kIOMainPortDefault,
        IOServiceMatching("IOSurfaceRoot"));
    if (!service) { CFRelease(surf); return -1; }

    kern_return_t kr = IOServiceOpen(service, mach_task_self(), 0, &g_conn);
    IOObjectRelease(service);
    if (kr != KERN_SUCCESS) { CFRelease(surf); return -1; }

    return 0;
}

/*
 * Build an OSUnserializeBinary payload from fuzzer data.
 *
 * The fuzzer mutates raw bytes; we interpret them as instructions
 * to build a STRUCTURALLY VALID binary serialization, so the kernel
 * gets past the format parser and into the actual value-handling code.
 *
 * Layout: [surfaceID:4][signature:4][...serialized words...]
 *
 * For s_set_value, the first 4 bytes of struct input are the surface ID,
 * followed by the serialized data. Total minimum is 13 bytes.
 */

/* Consume bytes from fuzzer data */
typedef struct {
    const uint8_t *data;
    size_t         size;
    size_t         pos;
} fuzz_reader_t;

static uint8_t  fread8(fuzz_reader_t *r)  { return r->pos < r->size ? r->data[r->pos++] : 0; }
static uint16_t fread16(fuzz_reader_t *r) { uint16_t v = fread8(r); v |= (uint16_t)fread8(r) << 8; return v; }
static uint32_t fread32(fuzz_reader_t *r) { uint32_t v = fread16(r); v |= (uint32_t)fread16(r) << 16; return v; }

/*
 * Build a valid binary serialization from fuzzer bytes.
 * Returns the payload (caller frees) and sets *out_len.
 *
 * Strategy: treat fuzzer bytes as a stream of "emit object" instructions.
 * Each byte's high nibble picks a type, low nibble picks sub-parameters.
 */
static uint8_t *build_binary_payload(fuzz_reader_t *r, size_t *out_len) {
    /* Max payload: 4KB (kernel limit for set_value is 0x1000) */
    uint32_t buf[1024];
    size_t   wpos = 0;
    int      depth = 0;
    int      items_at_depth[16] = {0};
    int      max_items_at_depth[16] = {0};
    int      in_collection = 0;

    /* Signature */
    buf[wpos++] = kOSSerializeBinarySignature;

    /* Root container: always a dictionary */
    uint8_t root_count = (fread8(r) % 4) + 1; /* 1-4 key-value pairs */
    buf[wpos++] = kOSSerializeDictionary | (root_count * 2);  /* count = pairs * 2 */
    depth = 1;
    max_items_at_depth[1] = root_count * 2;
    items_at_depth[1] = 0;
    in_collection = 1;

    /* Emit objects until we run out of fuzzer data or buffer space */
    while (r->pos < r->size && wpos < 900 && depth > 0) {
        int is_dict_key = (items_at_depth[depth] % 2 == 0) && in_collection;
        uint8_t cmd = fread8(r);

        uint32_t word = 0;
        int is_last_in_container = (items_at_depth[depth] + 1 >= max_items_at_depth[depth]);
        uint32_t end_flag = is_last_in_container ? kOSSerializeEndCollection : 0;

        if (is_dict_key) {
            /* Dictionary keys must be symbols */
            static const char *keys[] = {
                "IOSurfaceAllocSize", "IOSurfaceWidth", "IOSurfaceHeight",
                "IOSurfaceBytesPerRow", "IOSurfacePixelFormat", "IOSurfacePlaneCount",
                "IOSurfacePlaneInfo", "IOSurfaceIsGlobal", "IOSurfaceCacheMode",
                "IOSurfaceOffset", "IOSurfaceElementWidth", "IOSurfaceElementHeight",
                "k", "kk", "kkk", "v", "vv", "test",
                "IOSurfaceAllocSiz", /* off-by-one variant */
                "IOSurfaceBytesPerElement", "IOSurfaceSeed",
                "IOSurfaceCompressedTileData", "IOSurfaceMemoryRegion",
            };
            int nkeys = sizeof(keys)/sizeof(keys[0]);
            const char *key = keys[cmd % nkeys];
            size_t klen = strlen(key) + 1; /* include NUL */

            word = kOSSerializeSymbol | (uint32_t)klen | end_flag;
            buf[wpos++] = word;
            /* Copy key string, padded to 4-byte boundary */
            size_t padded = (klen + 3) & ~3;
            memset(&buf[wpos], 0, padded);
            memcpy(&buf[wpos], key, klen);
            wpos += padded / 4;
        } else {
            /* Value — pick type based on cmd */
            uint8_t type_sel = (cmd >> 4) & 0xF;
            uint8_t param = cmd & 0xF;

            switch (type_sel) {
            case 0: case 1: case 2: case 3: {
                /* Number (most common — exercises integer handling) */
                uint32_t nbytes;
                switch (param & 3) {
                    case 0: nbytes = 1; break;
                    case 1: nbytes = 2; break;
                    case 2: nbytes = 4; break;
                    default: nbytes = 8; break;
                }
                word = kOSSerializeNumber | (nbytes * 8) | end_flag;
                buf[wpos++] = word;
                uint32_t lo = fread32(r);
                uint32_t hi = fread32(r);
                if (nbytes <= 4) {
                    buf[wpos++] = lo;
                    buf[wpos++] = 0;
                } else {
                    buf[wpos++] = lo;
                    buf[wpos++] = hi;
                }
                break;
            }
            case 4: case 5: {
                /* String */
                uint8_t slen = (param + 1) * 2; /* 2-32 bytes */
                word = kOSSerializeString | slen | end_flag;
                buf[wpos++] = word;
                size_t padded = (slen + 3) & ~3;
                memset(&buf[wpos], 0, padded);
                for (int i = 0; i < slen - 1 && r->pos < r->size; i++)
                    ((uint8_t*)&buf[wpos])[i] = fread8(r);
                wpos += padded / 4;
                break;
            }
            case 6: case 7: {
                /* Data blob — exercises the data-copy path */
                uint16_t dlen = fread16(r) % 256 + 1; /* 1-256 bytes */
                word = kOSSerializeData | dlen | end_flag;
                buf[wpos++] = word;
                size_t padded = (dlen + 3) & ~3;
                memset(&buf[wpos], 0, padded);
                for (size_t i = 0; i < dlen && r->pos < r->size; i++)
                    ((uint8_t*)&buf[wpos])[i] = fread8(r);
                wpos += padded / 4;
                break;
            }
            case 8: {
                /* Boolean */
                word = kOSSerializeBoolean | (param & 1) | end_flag;
                buf[wpos++] = word;
                break;
            }
            case 9: case 10: {
                /* Nested dictionary (if depth allows) */
                if (depth < 4 && wpos < 850) {
                    uint8_t cnt = (param % 3) + 1; /* 1-3 pairs */
                    word = kOSSerializeDictionary | (cnt * 2) | end_flag;
                    buf[wpos++] = word;
                    depth++;
                    max_items_at_depth[depth] = cnt * 2;
                    items_at_depth[depth] = 0;
                    continue; /* don't increment parent counter yet */
                } else {
                    /* Fallback to number */
                    word = kOSSerializeNumber | 32 | end_flag;
                    buf[wpos++] = word;
                    buf[wpos++] = fread32(r);
                    buf[wpos++] = 0;
                }
                break;
            }
            case 11: case 12: {
                /* Nested array */
                if (depth < 4 && wpos < 850) {
                    uint8_t cnt = (param % 4) + 1;
                    word = kOSSerializeArray | cnt | end_flag;
                    buf[wpos++] = word;
                    depth++;
                    max_items_at_depth[depth] = cnt;
                    items_at_depth[depth] = 0;
                    in_collection = 0; /* arrays don't alternate key/value */
                    continue;
                } else {
                    word = kOSSerializeNumber | 32 | end_flag;
                    buf[wpos++] = word;
                    buf[wpos++] = fread32(r);
                    buf[wpos++] = 0;
                }
                break;
            }
            default: {
                /* Symbol (as value — valid in arrays) */
                const char *s = "fuzzval";
                size_t slen = strlen(s) + 1;
                word = kOSSerializeSymbol | (uint32_t)slen | end_flag;
                buf[wpos++] = word;
                size_t padded = (slen + 3) & ~3;
                memset(&buf[wpos], 0, padded);
                memcpy(&buf[wpos], s, slen);
                wpos += padded / 4;
                break;
            }
            }
        }

        items_at_depth[depth]++;

        /* Pop completed containers */
        while (depth > 0 && items_at_depth[depth] >= max_items_at_depth[depth]) {
            depth--;
            if (depth > 0) {
                items_at_depth[depth]++;
                in_collection = 1; /* back to parent dict */
            }
        }
    }

    *out_len = wpos * 4;
    uint8_t *result = malloc(*out_len);
    memcpy(result, buf, *out_len);
    return result;
}

/*
 * Exercise selector 9: s_set_value
 * Input struct: [surfaceID:4][serialized_data...]
 * Output struct: 4 bytes (result code)
 */
static void fuzz_set_value(const uint8_t *data, size_t size) {
    fuzz_reader_t r = {data, size, 0};
    size_t payload_len;
    uint8_t *payload = build_binary_payload(&r, &payload_len);

    /* Build the full struct: surfaceID + serialized */
    size_t full_len = 4 + payload_len;
    if (full_len < 13) { free(payload); return; } /* kernel minimum */

    uint8_t *full = malloc(full_len);
    memcpy(full, &g_surface_id, 4);
    memcpy(full + 4, payload, payload_len);
    free(payload);

    uint32_t out = 0;
    size_t out_len = sizeof(out);

    IOConnectCallStructMethod(g_conn, 9, full, full_len, &out, &out_len);
    free(full);
}

/*
 * Exercise selector 10: s_get_value
 * Same input format, variable output
 */
static void fuzz_get_value(const uint8_t *data, size_t size) {
    fuzz_reader_t r = {data, size, 0};
    size_t payload_len;
    uint8_t *payload = build_binary_payload(&r, &payload_len);

    size_t full_len = 4 + payload_len;
    if (full_len < 13) { free(payload); return; }

    uint8_t *full = malloc(full_len);
    memcpy(full, &g_surface_id, 4);
    memcpy(full + 4, payload, payload_len);
    free(payload);

    uint8_t out_buf[4096];
    size_t out_len = sizeof(out_buf);

    IOConnectCallStructMethod(g_conn, 10, full, full_len, out_buf, &out_len);
    free(full);
}

/*
 * Exercise selector 11: s_remove_value
 * Same input format
 */
static void fuzz_remove_value(const uint8_t *data, size_t size) {
    fuzz_reader_t r = {data, size, 0};
    size_t payload_len;
    uint8_t *payload = build_binary_payload(&r, &payload_len);

    size_t full_len = 4 + payload_len;
    if (full_len < 13) { free(payload); return; }

    uint8_t *full = malloc(full_len);
    memcpy(full, &g_surface_id, 4);
    memcpy(full + 4, payload, payload_len);
    free(payload);

    uint32_t out = 0;
    size_t out_len = sizeof(out);

    IOConnectCallStructMethod(g_conn, 11, full, full_len, &out, &out_len);
    free(full);
}

/*
 * Exercise selector 53: s_set_data_property
 * scalarIn: [surfaceID, propertyIndex]
 * structIn: raw data blob
 */
static void fuzz_set_data_property(const uint8_t *data, size_t size) {
    if (size < 2) return;

    uint64_t scalars[2];
    scalars[0] = g_surface_id;
    scalars[1] = data[0] % 8; /* index 0-7, kernel checks < 6 but let's probe */

    IOConnectCallMethod(g_conn, 53,
        scalars, 2,         /* scalarIn */
        data + 1, size - 1, /* structIn */
        NULL, NULL,         /* scalarOut */
        NULL, NULL);        /* structOut */
}

/*
 * Exercise selector 54: s_get_data_property
 * scalarIn: [surfaceID, propertyIndex]
 * scalarOut: [2 values]
 * structOut: variable
 */
static void fuzz_get_data_property(const uint8_t *data, size_t size) {
    if (size < 1) return;

    uint64_t scalars_in[2];
    scalars_in[0] = g_surface_id;
    scalars_in[1] = data[0] % 8;

    uint64_t scalars_out[2] = {0};
    uint32_t sc_out_cnt = 2;

    uint8_t struct_out[2048];
    size_t struct_out_len = sizeof(struct_out);

    IOConnectCallMethod(g_conn, 54,
        scalars_in, 2,
        NULL, 0,
        scalars_out, &sc_out_cnt,
        struct_out, &struct_out_len);
}

/*
 * Exercise selector 57: s_set_cv_bridged_keys
 * structIn: ANY (serialized data)
 */
static void fuzz_set_cv_bridged(const uint8_t *data, size_t size) {
    fuzz_reader_t r = {data, size, 0};
    size_t payload_len;
    uint8_t *payload = build_binary_payload(&r, &payload_len);

    size_t full_len = 4 + payload_len;
    if (full_len < 13) { free(payload); return; }

    uint8_t *full = malloc(full_len);
    memcpy(full, &g_surface_id, 4);
    memcpy(full + 4, payload, payload_len);
    free(payload);

    IOConnectCallStructMethod(g_conn, 57, full, full_len, NULL, NULL);
    free(full);
}

/*
 * Exercise selector 32: s_get_graphics_comm_page_address
 * No struct in, 1 scalar out — potential info leak
 */
static void fuzz_get_gfx_comm_page(void) {
    uint64_t scalar_out = 0;
    uint32_t sc_cnt = 1;
    IOConnectCallScalarMethod(g_conn, 32, NULL, 0, &scalar_out, &sc_cnt);
    /* If scalar_out looks like a kernel pointer (0xffff...), that's an info leak */
}

/*
 * Also do a set-then-get sequence to test interaction bugs
 */
static void fuzz_set_then_get(const uint8_t *data, size_t size) {
    if (size < 4) return;

    /* Set a value */
    fuzz_set_value(data, size / 2);

    /* Get it back — type confusion possible if set corrupted state */
    fuzz_get_value(data + size/2, size - size/2);
}

/*
 * Also do set_data_property then get_data_property sequence
 */
static void fuzz_data_prop_sequence(const uint8_t *data, size_t size) {
    if (size < 4) return;

    uint8_t idx = data[0] % 6; /* valid index range */

    /* Set */
    uint64_t set_scalars[2] = {g_surface_id, idx};
    size_t dlen = (size - 1 > 1024) ? 1024 : size - 1;
    IOConnectCallMethod(g_conn, 53, set_scalars, 2, data + 1, dlen, NULL, NULL, NULL, NULL);

    /* Get */
    uint64_t get_scalars[2] = {g_surface_id, idx};
    uint64_t sc_out[2] = {0};
    uint32_t sc_cnt = 2;
    uint8_t buf[2048];
    size_t buf_len = sizeof(buf);
    IOConnectCallMethod(g_conn, 54, get_scalars, 2, NULL, 0, sc_out, &sc_cnt, buf, &buf_len);
}

/* ---- libFuzzer entry point ---- */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) return 0;

    if (ensure_connection() != 0) return 0;

    /* First byte selects which target to exercise */
    uint8_t target = data[0] % 9;
    data++; size--;

    switch (target) {
    case 0: fuzz_set_value(data, size); break;
    case 1: fuzz_get_value(data, size); break;
    case 2: fuzz_remove_value(data, size); break;
    case 3: fuzz_set_data_property(data, size); break;
    case 4: fuzz_get_data_property(data, size); break;
    case 5: fuzz_set_cv_bridged(data, size); break;
    case 6: fuzz_get_gfx_comm_page(); break;
    case 7: fuzz_set_then_get(data, size); break;
    case 8: fuzz_data_prop_sequence(data, size); break;
    }

    return 0;
}
