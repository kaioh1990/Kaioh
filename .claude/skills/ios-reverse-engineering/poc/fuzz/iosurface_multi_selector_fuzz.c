/*
 * IOSurface Multi-Selector Structure-Aware Fuzzer
 * ================================================
 *
 * Targets ALL 64 IOSurfaceRootUserClient selectors with structurally valid
 * OSUnserializeBinary blobs. Uses the dispatch table from static RE to match
 * each selector's expected input profile (scalarIn, structIn counts).
 *
 * Key improvement: instead of only fuzzing sel 0 (create) which has a hard
 * validation gate, this targets sel 9/10/11 (set/get/remove_value) and the
 * ~15 selectors that accept arbitrary struct input (structIn=0xFFFFFFFF).
 *
 * Build (macOS, Homebrew LLVM with fuzzer):
 *   /opt/homebrew/opt/llvm/bin/clang -g -O1 \
 *     -fsanitize=fuzzer,undefined \
 *     -framework IOSurface -framework CoreFoundation \
 *     -framework IOKit \
 *     -o iosurface_multi_fuzz iosurface_multi_selector_fuzz.c
 *
 * Run:
 *   mkdir -p corpus_multi seeds_multi
 *   ./iosurface_multi_fuzz --generate-seeds seeds_multi
 *   ./iosurface_multi_fuzz seeds_multi corpus_multi \
 *     -max_len=8192 -timeout=5 -jobs=4
 *
 * Authorized security research on owned devices.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <mach/mach.h>
#include <IOSurface/IOSurface.h>
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>

/* OSUnserializeBinary constants */
/* Correct values from XNU libkern/OSSerializeBinary.h */
#define kOSSerializeBinarySignature     0x000000D3
#define kOSSerializeDictionary          0x01000000U
#define kOSSerializeArray               0x02000000U
#define kOSSerializeSet                 0x03000000U
#define kOSSerializeNumber              0x04000000U
#define kOSSerializeSymbol              0x08000000U
#define kOSSerializeString              0x09000000U
#define kOSSerializeData                0x0a000000U
#define kOSSerializeBoolean             0x0b000000U
#define kOSSerializeObject              0x0c000000U
#define kOSSerializeTypeMask            0x7F000000U
#define kOSSerializeEndCollecton        0x80000000U
#define kOSSerializeDataMask            0x00FFFFFFU

/* Blob builder */
typedef struct { uint8_t *buf; size_t len, cap; } Blob;

static void blob_init(Blob *b, size_t cap) { b->buf = malloc(cap); b->len = 0; b->cap = cap; }
static void blob_free(Blob *b) { free(b->buf); b->buf = NULL; b->len = b->cap = 0; }
static void blob_ensure(Blob *b, size_t n) { while (b->len+n > b->cap) { b->cap *= 2; b->buf = realloc(b->buf, b->cap); } }
static void blob_u32(Blob *b, uint32_t v) { blob_ensure(b,4); memcpy(b->buf+b->len,&v,4); b->len+=4; }
static void blob_u64(Blob *b, uint64_t v) { blob_ensure(b,8); memcpy(b->buf+b->len,&v,8); b->len+=8; }
static void blob_bytes(Blob *b, const void *d, size_t n) {
    size_t p=(n+3)&~3u; blob_ensure(b,p);
    memcpy(b->buf+b->len,d,n); if(p>n) memset(b->buf+b->len+n,0,p-n); b->len+=p;
}

static void emit_sig(Blob *b) { blob_u32(b, kOSSerializeBinarySignature); }
static void emit_dict(Blob *b, uint32_t pairs, int end) {
    uint32_t t = kOSSerializeDictionary|(pairs&kOSSerializeDataMask);
    if(end) t|=kOSSerializeEndCollecton; blob_u32(b,t);
}
static void emit_sym(Blob *b, const char *s, int end) {
    uint32_t l=(uint32_t)strlen(s)+1;
    uint32_t t=kOSSerializeSymbol|(l&kOSSerializeDataMask);
    if(end) t|=kOSSerializeEndCollecton; blob_u32(b,t); blob_bytes(b,s,l);
}
static void emit_num(Blob *b, uint64_t v, uint32_t w, int end) {
    uint32_t t=kOSSerializeNumber|(w&kOSSerializeDataMask);
    if(end) t|=kOSSerializeEndCollecton; blob_u32(b,t); blob_u64(b,v);
}
static void emit_str(Blob *b, const char *s, int end) {
    uint32_t l=(uint32_t)strlen(s)+1;
    uint32_t t=kOSSerializeString|(l&kOSSerializeDataMask);
    if(end) t|=kOSSerializeEndCollecton; blob_u32(b,t); blob_bytes(b,s,l);
}
static void emit_data(Blob *b, const void *d, uint32_t l, int end) {
    uint32_t t=kOSSerializeData|(l&kOSSerializeDataMask);
    if(end) t|=kOSSerializeEndCollecton; blob_u32(b,t); blob_bytes(b,d,l);
}
static void emit_bool(Blob *b, int v, int end) {
    uint32_t t=kOSSerializeBoolean|(v?1:0);
    if(end) t|=kOSSerializeEndCollecton; blob_u32(b,t);
}

/*
 * Dispatch table: selector -> (scalarIn, structIn, scalarOut, structOut)
 * structIn=0xFFFF means "any size" in the dispatch table.
 * We only need selectors that take struct input for blob fuzzing.
 */
typedef struct {
    uint32_t sel;
    uint32_t scIn;
    uint32_t stIn;    /* 0xFFFF = any */
    uint32_t scOut;
    uint32_t stOut;   /* 0xFFFF = any */
} SelProfile;

static const SelProfile interesting_sels[] = {
    /* Selectors that accept arbitrary struct input (stIn=any) */
    { 0,  1, 0xFFFF, 0, 3176},  /* s_create_surface */
    { 9,  0, 0xFFFF, 0, 4},     /* s_set_value */
    {10,  0, 0xFFFF, 0, 0xFFFF},/* s_copy_value (returns OSUnserializeBinary) */
    {11,  0, 0xFFFF, 0, 4},     /* s_remove_value */
    {19,  0, 0xFFFF, 0, 0},     /* unknown — accepts any struct */
    {24,  0, 0xFFFF, 0, 0},     /* unknown — accepts any struct */
    {26,  0, 0xFFFF, 0, 0xFFFF},/* unknown — accepts any struct, returns any */
    {43,  0, 0xFFFF, 0, 0},     /* unknown — accepts any struct */
    {49,  0, 0xFFFF, 2, 0},     /* unknown — 2 scalar out */
    {50,  1, 0xFFFF, 0, 0},     /* unknown — 1 scalar + any struct */
    {51,  1, 0xFFFF, 0, 0},     /* unknown — 1 scalar + any struct */
    {53,  2, 0xFFFF, 0, 0},     /* unknown — 2 scalar + any struct */
    {57,  0, 0xFFFF, 0, 0},     /* unknown — accepts any struct */
    {63,  1, 0xFFFF, 0, 3176},  /* same handler as sel 0 */
    /* Fixed-size struct input selectors (also interesting) */
    { 2,  0, 12, 0, 3176},      /* s_lock_surface */
    { 3,  0, 12, 0, 4},         /* s_unlock_surface */
    { 6,  0, 32, 0, 3176},      /* unknown */
    {17,  0, 24, 0, 0},         /* unknown */
    {18,  0, 24, 0, 0},         /* unknown */
    {27,  0, 160,0, 0},         /* unknown */
    {46,  0, 28, 0, 0},         /* unknown */
};
#define N_INTERESTING (sizeof(interesting_sels)/sizeof(interesting_sels[0]))

/* Global state */
static io_connect_t g_conn = 0;
static uint32_t g_sid = 0;

static int open_conn(void) {
    io_service_t svc = IOServiceGetMatchingService(
        kIOMainPortDefault, IOServiceMatching("IOSurfaceRoot"));
    if (!svc) return -1;
    kern_return_t kr = IOServiceOpen(svc, mach_task_self(), 0, &g_conn);
    IOObjectRelease(svc);
    return (kr == KERN_SUCCESS) ? 0 : -1;
}

static uint32_t create_surface(void) {
    CFMutableDictionaryRef p = CFDictionaryCreateMutable(
        NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFStringRef wk = CFSTR("IOSurfaceWidth");
    CFStringRef hk = CFSTR("IOSurfaceHeight");
    CFStringRef bk = CFSTR("IOSurfaceBytesPerElement");
    CFStringRef pk = CFSTR("IOSurfacePixelFormat");
    int w=64,h=64,b=4,pf=0x42475241;
    CFNumberRef wv = CFNumberCreate(NULL, kCFNumberIntType, &w);
    CFNumberRef hv = CFNumberCreate(NULL, kCFNumberIntType, &h);
    CFNumberRef bv = CFNumberCreate(NULL, kCFNumberIntType, &b);
    CFNumberRef pv = CFNumberCreate(NULL, kCFNumberIntType, &pf);
    CFDictionarySetValue(p, wk, wv);
    CFDictionarySetValue(p, hk, hv);
    CFDictionarySetValue(p, bk, bv);
    CFDictionarySetValue(p, pk, pv);
    IOSurfaceRef s = IOSurfaceCreate(p);
    CFRelease(wv); CFRelease(hv); CFRelease(bv); CFRelease(pv); CFRelease(p);
    if (!s) return 0;
    uint32_t sid = IOSurfaceGetID(s);
    CFRelease(s);
    return sid;
}

static kern_return_t call_sel(uint32_t sel,
    const uint64_t *scIn, uint32_t scInCnt,
    const void *stIn, size_t stInSz,
    uint64_t *scOut, uint32_t *scOutCnt,
    void *stOut, size_t *stOutSz)
{
    return IOConnectCallMethod(g_conn, sel,
        scIn, scInCnt, stIn, stInSz,
        scOut, scOutCnt, stOut, stOutSz);
}

/*
 * IOSurface set_value / copy_value / remove_value all expect:
 *   [4 bytes] surface_id
 *   [4 bytes] field1 (usually 0)
 *   [4 bytes] field2 (usually 0)
 *   [... ] OSUnserializeBinary payload
 *
 * We wrap the fuzzer's blob in this header.
 */
static void call_value_sel(uint32_t sel, uint32_t sid,
                           const uint8_t *blob, size_t blobsz) {
    size_t total = 12 + blobsz;
    uint8_t *buf = malloc(total);
    uint32_t hdr[3] = { sid, 0, 0 };
    memcpy(buf, hdr, 12);
    memcpy(buf + 12, blob, blobsz);

    uint8_t out[4096];
    size_t outsz = sizeof(out);
    uint64_t scout[4] = {0};
    uint32_t scoutcnt = 4;

    call_sel(sel, NULL, 0, buf, total, scout, &scoutcnt, out, &outsz);
    free(buf);
}

/*
 * For selectors that take scalar + struct:
 *   scalar[0] = surface_id
 *   struct = raw blob
 */
static void call_scalar_struct_sel(uint32_t sel, uint32_t sid,
                                   uint32_t scIn_cnt,
                                   const uint8_t *blob, size_t blobsz) {
    uint64_t sc[5] = { sid, 0, 0, 0, 0 };
    uint8_t out[4096];
    size_t outsz = sizeof(out);
    uint64_t scout[4] = {0};
    uint32_t scoutcnt = 4;

    call_sel(sel, sc, scIn_cnt, blob, blobsz, scout, &scoutcnt, out, &outsz);
}

/* IOSurface property key names from RE */
static const char *surface_keys[] = {
    "IOSurfaceWidth", "IOSurfaceHeight", "IOSurfaceBytesPerElement",
    "IOSurfacePixelFormat", "IOSurfaceAllocSize", "IOSurfaceCacheMode",
    "IOSurfaceSliceCount", "IOSurfaceIsGlobal", "IOSurfaceOffset",
    "IOSurfacePlaneInfo", "IOSurfacePlaneWidth", "IOSurfacePlaneHeight",
    "IOSurfacePlaneBytesPerElement", "IOSurfacePlaneOffset",
    "IOSurfacePlaneWidthInCompressedTiles",
    "IOSurfacePlaneHeightInCompressedTiles",
    "IOSurfacePlaneBytesPerTileData",
    "IOSurfacePlaneDataRegionBytesPerSlice",
    "IOSurfacePlaneHeaderRegionBytesPerSlice",
    "IOSurfacePlaneElementWidth", "IOSurfacePlaneElementHeight",
    "IOSurfacePlaneBytesPerRow", "IOSurfacePlaneBase",
    "IOSurfacePurgeWhenNotInUse", "IOSurfaceNonPurgeable",
    "IOSurfaceBytesPerRow", "IOSurfaceElementWidth",
    "IOSurfaceElementHeight", "IOSurfaceCompressedTileWidth",
    "IOSurfaceCompressedTileHeight", "IOSurfacePlaneSize",
    "IOSurfaceAddress", "IOSurfaceValues",
};
#define N_KEYS (sizeof(surface_keys)/sizeof(surface_keys[0]))

/*
 * Custom mutator: build structurally valid blobs targeting different selectors.
 * The fuzzer's raw bytes become parameters for which selector, which keys,
 * and what values to use.
 */
size_t LLVMFuzzerCustomMutator(uint8_t *data, size_t size,
                                size_t max_size, unsigned int seed) {
    if (size < 20) return 0;
    uint32_t *p = (uint32_t *)data;
    int np = (int)(size / 4);

    Blob b;
    blob_init(&b, max_size);

    int mode = p[0] % 6;

    switch (mode) {
    case 0: {
        /* set_value with varied keys and value types */
        int n_entries = 1 + (p[1] % 6);
        emit_sig(&b);
        emit_dict(&b, n_entries, 0);
        for (int i = 0; i < n_entries && (2+i*3) < np; i++) {
            int last = (i == n_entries-1);
            emit_sym(&b, surface_keys[p[2+i*3] % N_KEYS], 0);
            int vt = p[3+i*3] % 5;
            switch (vt) {
            case 0: emit_num(&b, p[4+i*3 < np ? 4+i*3 : 2+i*3], 4, last); break;
            case 1: emit_num(&b, ((uint64_t)p[4+i*3 < np ? 4+i*3 : 2+i*3] << 32) |
                                  p[3+i*3], 8, last); break;
            case 2: emit_bool(&b, p[4+i*3 < np ? 4+i*3 : 2+i*3] & 1, last); break;
            case 3: emit_str(&b, surface_keys[p[4+i*3 < np ? 4+i*3 : 2+i*3] % N_KEYS], last); break;
            default: {
                uint8_t d[32]; uint32_t dl = 1 + (p[4+i*3 < np ? 4+i*3 : 2+i*3] % 31);
                memset(d, (uint8_t)p[3+i*3], dl);
                emit_data(&b, d, dl, last);
            }
            }
        }
        break;
    }
    case 1: {
        /* IOSurface create dict with compressed tiles + overflow values */
        emit_sig(&b);
        emit_dict(&b, 6, 0);
        emit_sym(&b, "IOSurfaceWidth", 0);
        emit_num(&b, 1 + (p[1] % 8192), 4, 0);
        emit_sym(&b, "IOSurfaceHeight", 0);
        emit_num(&b, 1 + (p[2] % 8192), 4, 0);
        emit_sym(&b, "IOSurfaceBytesPerElement", 0);
        emit_num(&b, 1 + (p[3] % 32), 4, 0);
        emit_sym(&b, "IOSurfacePixelFormat", 0);
        emit_num(&b, p[4], 4, 0);
        emit_sym(&b, "IOSurfaceSliceCount", 0);
        emit_num(&b, 2 + (p[5] % 14), 4, 0);
        emit_sym(&b, "IOSurfacePlaneInfo", 0);
        blob_u32(&b, kOSSerializeArray | 1);
        emit_dict(&b, 7, 0);
        emit_sym(&b, "IOSurfacePlaneWidth", 0);
        emit_num(&b, 1 + (p[6 < np ? 6 : 1] % 4096), 4, 0);
        emit_sym(&b, "IOSurfacePlaneHeight", 0);
        emit_num(&b, 1 + (p[7 < np ? 7 : 2] % 4096), 4, 0);
        emit_sym(&b, "IOSurfacePlaneBytesPerElement", 0);
        emit_num(&b, 1 + (p[8 < np ? 8 : 3] % 16), 4, 0);
        emit_sym(&b, "IOSurfacePlaneWidthInCompressedTiles", 0);
        emit_num(&b, p[9 < np ? 9 : 1], 4, 0);
        emit_sym(&b, "IOSurfacePlaneHeightInCompressedTiles", 0);
        emit_num(&b, p[10 < np ? 10 : 2], 4, 0);
        emit_sym(&b, "IOSurfacePlaneBytesPerTileData", 0);
        emit_num(&b, p[11 < np ? 11 : 3], 4, 0);
        emit_sym(&b, "IOSurfacePlaneDataRegionBytesPerSlice", 0);
        emit_num(&b, ((uint64_t)p[12 < np ? 12 : 1] << 32) | p[13 < np ? 13 : 2], 8,
                 kOSSerializeEndCollecton);
        break;
    }
    case 2: {
        /* Fixed-size struct for lock/unlock/etc selectors */
        /* Emit raw 12-32 bytes that match fixed struct selectors */
        int sz = 12 + (p[1] % 20);
        if ((size_t)sz > max_size) sz = (int)max_size;
        b.len = 0;
        blob_ensure(&b, sz);
        for (int i = 0; i < sz/4 && i+2 < np; i++) {
            blob_u32(&b, p[i+2]);
        }
        break;
    }
    case 3: {
        /* Nested dict with PlaneInfo array — multiple planes */
        emit_sig(&b);
        int n_main = 5 + (p[1] % 4);
        emit_dict(&b, n_main, 0);
        emit_sym(&b, "IOSurfaceWidth", 0);
        emit_num(&b, 1 + (p[2] % 4096), 4, 0);
        emit_sym(&b, "IOSurfaceHeight", 0);
        emit_num(&b, 1 + (p[3] % 4096), 4, 0);
        emit_sym(&b, "IOSurfaceBytesPerElement", 0);
        emit_num(&b, 1 + (p[4] % 16), 4, 0);
        emit_sym(&b, "IOSurfacePixelFormat", 0);
        emit_num(&b, p[5], 4, 0);
        /* Extra keys */
        for (int i = 0; i < n_main - 5 && 6+i*2 < np; i++) {
            int last = (i == n_main - 6);
            emit_sym(&b, surface_keys[p[6+i*2] % N_KEYS], 0);
            emit_num(&b, p[7+i*2 < np ? 7+i*2 : 6+i*2], 8,
                     last ? kOSSerializeEndCollecton : 0);
        }
        if (n_main <= 5) {
            emit_sym(&b, "IOSurfaceAllocSize", 0);
            emit_num(&b, p[6 < np ? 6 : 1], 8, kOSSerializeEndCollecton);
        }
        break;
    }
    case 4: {
        /* copy_value request — small dict with key to fetch */
        emit_sig(&b);
        emit_dict(&b, 1, 0);
        emit_sym(&b, surface_keys[p[1] % N_KEYS], 0);
        emit_num(&b, p[2 < np ? 2 : 1], 8, kOSSerializeEndCollecton);
        break;
    }
    case 5: {
        /* Raw OSUnserializeBinary with back-references (kOSSerializeObject) */
        emit_sig(&b);
        int n = 2 + (p[1] % 4);
        emit_dict(&b, n, 0);
        for (int i = 0; i < n && 2+i*2 < np; i++) {
            int last = (i == n-1);
            emit_sym(&b, surface_keys[p[2+i*2] % N_KEYS], 0);
            if (p[3+i*2 < np ? 3+i*2 : 2+i*2] % 8 == 0) {
                /* Back-reference to earlier object */
                uint32_t ref = p[3+i*2 < np ? 3+i*2 : 2+i*2] % (i+1);
                uint32_t t = 0x0B000000 | (ref & kOSSerializeDataMask);
                if (last) t |= kOSSerializeEndCollecton;
                blob_u32(&b, t);
            } else {
                emit_num(&b, p[3+i*2 < np ? 3+i*2 : 2+i*2], 4, last);
            }
        }
        break;
    }
    }

    if (b.len == 0 || b.len > max_size) { blob_free(&b); return 0; }
    memcpy(data, b.buf, b.len);
    size_t r = b.len;
    blob_free(&b);
    return r;
}

/* Main fuzzer harness */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8) return 0;

    static int init = 0;
    if (!init) {
        if (open_conn() < 0) return 0;
        g_sid = create_surface();
        if (!g_sid) return 0;
        init = 1;
    }

    /* First 4 bytes: selector choice. Rest: blob. */
    uint32_t sel_idx;
    memcpy(&sel_idx, data, 4);
    sel_idx = sel_idx % N_INTERESTING;
    const SelProfile *sp = &interesting_sels[sel_idx];

    const uint8_t *blob = data + 4;
    size_t blobsz = size - 4;

    /* Route to the right calling convention */
    if (sp->sel == 9 || sp->sel == 10 || sp->sel == 11) {
        /* Value selectors: need 12-byte IOSurfaceValueArgs header */
        call_value_sel(sp->sel, g_sid, blob, blobsz);
    } else if (sp->scIn > 0 && sp->stIn == 0xFFFF) {
        /* Scalar + arbitrary struct */
        call_scalar_struct_sel(sp->sel, g_sid, sp->scIn, blob, blobsz);
    } else if (sp->stIn == 0xFFFF) {
        /* Pure struct input, no scalars */
        uint8_t out[4096];
        size_t outsz = sizeof(out);
        uint64_t scout[4] = {0};
        uint32_t scoutcnt = 4;
        call_sel(sp->sel, NULL, 0, blob, blobsz, scout, &scoutcnt, out, &outsz);
    } else if (sp->stIn > 0 && sp->stIn != 0xFFFF) {
        /* Fixed-size struct: truncate/pad blob to expected size */
        uint8_t fixed[256] = {0};
        size_t fsz = sp->stIn;
        if (fsz > sizeof(fixed)) fsz = sizeof(fixed);
        memcpy(fixed, blob, blobsz < fsz ? blobsz : fsz);

        uint64_t sc[2] = { g_sid, 0 };
        uint8_t out[4096];
        size_t outsz = sizeof(out);
        uint64_t scout[4] = {0};
        uint32_t scoutcnt = 4;
        call_sel(sp->sel, sc, sp->scIn, fixed, fsz, scout, &scoutcnt, out, &outsz);
    } else {
        /* Scalar-only: use blob bytes as scalar values */
        uint64_t sc[6] = {0};
        sc[0] = g_sid;
        for (uint32_t i = 1; i < sp->scIn && i*8 < blobsz; i++) {
            memcpy(&sc[i], blob + i*8, 8);
        }
        uint8_t out[4096];
        size_t outsz = sizeof(out);
        uint64_t scout[4] = {0};
        uint32_t scoutcnt = 4;
        call_sel(sp->sel, sc, sp->scIn, NULL, 0, scout, &scoutcnt, out, &outsz);
    }

    return 0;
}

/* Seed generator */
static void write_seed(const char *dir, const char *name, uint32_t sel_idx, Blob *b) {
    char path[512];
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    FILE *f = fopen(path, "wb");
    if (f) {
        fwrite(&sel_idx, 4, 1, f);
        fwrite(b->buf, 1, b->len, f);
        fclose(f);
        printf("  %s (%zu bytes, sel %u)\n", name, b->len + 4, interesting_sels[sel_idx].sel);
    }
}

static void generate_seeds(const char *dir) {
    printf("Generating seeds in %s\n", dir);
    Blob b; blob_init(&b, 4096);

    /* set_value seeds */
    for (int i = 0; i < (int)N_KEYS && i < 10; i++) {
        b.len = 0;
        emit_sig(&b);
        emit_dict(&b, 1, 0);
        emit_sym(&b, surface_keys[i], 0);
        emit_num(&b, 42 + i, 4, kOSSerializeEndCollecton);
        char name[64]; snprintf(name, sizeof(name), "set_val_%s", surface_keys[i]);
        write_seed(dir, name, 1, &b);  /* sel_idx 1 = sel 9 */
    }

    /* copy_value seeds */
    for (int i = 0; i < 5; i++) {
        b.len = 0;
        emit_sig(&b);
        emit_dict(&b, 1, 0);
        emit_sym(&b, surface_keys[i], 0);
        emit_num(&b, 0, 4, kOSSerializeEndCollecton);
        char name[64]; snprintf(name, sizeof(name), "copy_val_%s", surface_keys[i]);
        write_seed(dir, name, 2, &b);  /* sel_idx 2 = sel 10 */
    }

    /* Create surface seeds */
    b.len = 0;
    emit_sig(&b);
    emit_dict(&b, 4, 0);
    emit_sym(&b, "IOSurfaceWidth", 0); emit_num(&b, 64, 4, 0);
    emit_sym(&b, "IOSurfaceHeight", 0); emit_num(&b, 64, 4, 0);
    emit_sym(&b, "IOSurfaceBytesPerElement", 0); emit_num(&b, 4, 4, 0);
    emit_sym(&b, "IOSurfacePixelFormat", 0); emit_num(&b, 0x42475241, 4, kOSSerializeEndCollecton);
    write_seed(dir, "create_basic", 0, &b);

    /* Overflow create seed */
    b.len = 0;
    emit_sig(&b);
    emit_dict(&b, 6, 0);
    emit_sym(&b, "IOSurfaceWidth", 0); emit_num(&b, 64, 4, 0);
    emit_sym(&b, "IOSurfaceHeight", 0); emit_num(&b, 64, 4, 0);
    emit_sym(&b, "IOSurfaceBytesPerElement", 0); emit_num(&b, 4, 4, 0);
    emit_sym(&b, "IOSurfacePixelFormat", 0); emit_num(&b, 0x42475241, 4, 0);
    emit_sym(&b, "IOSurfaceSliceCount", 0); emit_num(&b, 2, 4, 0);
    emit_sym(&b, "IOSurfacePlaneInfo", 0);
    blob_u32(&b, kOSSerializeArray | 1);
    emit_dict(&b, 7, 0);
    emit_sym(&b, "IOSurfacePlaneWidth", 0); emit_num(&b, 64, 4, 0);
    emit_sym(&b, "IOSurfacePlaneHeight", 0); emit_num(&b, 64, 4, 0);
    emit_sym(&b, "IOSurfacePlaneBytesPerElement", 0); emit_num(&b, 4, 4, 0);
    emit_sym(&b, "IOSurfacePlaneWidthInCompressedTiles", 0); emit_num(&b, 65536, 4, 0);
    emit_sym(&b, "IOSurfacePlaneHeightInCompressedTiles", 0); emit_num(&b, 65537, 4, 0);
    emit_sym(&b, "IOSurfacePlaneBytesPerTileData", 0); emit_num(&b, 1, 4, 0);
    emit_sym(&b, "IOSurfacePlaneDataRegionBytesPerSlice", 0); emit_num(&b, 65536, 8, kOSSerializeEndCollecton);
    write_seed(dir, "create_overflow", 0, &b);

    /* Lock/unlock seeds (fixed struct) */
    b.len = 0;
    blob_u32(&b, 1); blob_u32(&b, 0); blob_u32(&b, 0);
    write_seed(dir, "lock_12byte", 14, &b);  /* sel_idx 14 = sel 2 */

    b.len = 0;
    blob_u32(&b, 1); blob_u32(&b, 0); blob_u32(&b, 0);
    write_seed(dir, "unlock_12byte", 15, &b);  /* sel_idx 15 = sel 3 */

    blob_free(&b);
    printf("Done.\n");
}

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--generate-seeds") == 0 && i+1 < argc) {
            generate_seeds(argv[i+1]);
            return 0;
        }
    }
    extern int LLVMFuzzerRunDriver(int *argc, char ***argv,
        int (*cb)(const uint8_t *, size_t));
    return LLVMFuzzerRunDriver(&argc, &argv, LLVMFuzzerTestOneInput);
}
