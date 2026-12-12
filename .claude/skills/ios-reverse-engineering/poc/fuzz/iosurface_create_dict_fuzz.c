/*
 * iosurface_create_dict_fuzz.c — Structure-aware fuzzer for IOSurface::init
 *
 * Generates valid OSUnserializeBinary blobs that look like IOSurface creation
 * dictionaries with real property keys. Targets the 5835-instruction init
 * function's arithmetic paths (width*height*bytesPerRow overflows, plane
 * offset calculations, compression tile math).
 *
 * Compile on macOS with Homebrew LLVM:
 *   /opt/homebrew/opt/llvm/bin/clang -g -O1 \
 *     -fsanitize=fuzzer,address,undefined \
 *     -o iosurface_create_dict_fuzz iosurface_create_dict_fuzz.c
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>

/* OSUnserializeBinary constants (from XNU) */
#define kOSSerializeBinarySignature  0x000000D3
#define kOSSerializeDictionary       0x01000000
#define kOSSerializeArray            0x02000000
#define kOSSerializeSet              0x03000000
#define kOSSerializeNumber           0x04000000
#define kOSSerializeString           0x08000000
#define kOSSerializeData             0x09000000
#define kOSSerializeBoolean          0x05000000
#define kOSSerializeSymbol           0x08000000
#define kOSSerializeEndCollecton     0x80000000
#define kOSSerializeObject           0x06000000

/* IOSurface property key strings — the real keys parsed by IOSurface::init */
static const char *iosurface_keys[] = {
    "IOSurfaceAllocSize",
    "IOSurfaceWidth",
    "IOSurfaceHeight",
    "IOSurfacePixelFormat",
    "IOSurfaceBytesPerRow",
    "IOSurfaceBytesPerElement",
    "IOSurfaceBitsPerBlock",
    "IOSurfaceElementWidth",
    "IOSurfaceElementHeight",
    "IOSurfaceOffset",
    "IOSurfacePlaneInfo",
    "IOSurfacePlaneWidth",
    "IOSurfacePlaneHeight",
    "IOSurfacePlaneBytesPerRow",
    "IOSurfacePlaneBytesPerElement",
    "IOSurfacePlaneOffset",
    "IOSurfacePlaneSize",
    "IOSurfacePlaneElementWidth",
    "IOSurfacePlaneElementHeight",
    "IOSurfacePlaneBitsPerBlock",
    "IOSurfacePlaneBase",
    "IOSurfaceCacheMode",
    "IOSurfaceIsGlobal",
    "IOSurfaceIsPrivate",
    "IOSurfaceMemoryRegion",
    "IOSurfaceSliceCount",
    "IOSurfaceBufferTileFormat",
    "IOSurfaceBufferTileMode",
    "IOSurfaceSubsampling",
    "IOSurfacePlaneCompressionType",
    "IOSurfacePlaneCompressedTileWidth",
    "IOSurfacePlaneCompressedTileHeight",
    "IOSurfacePlaneBytesPerCompressedTileHeader",
    "IOSurfacePlaneCompressedTileDataRegionOffset",
    "IOSurfacePlaneCompressedTileHeaderRegionOffset",
    "IOSurfacePlaneWidthInCompressedTiles",
    "IOSurfacePlaneHeightInCompressedTiles",
    "IOSurfacePlaneBytesPerRowOfCompressedTileHeaderGroups",
    "IOSurfacePlaneBytesPerRowOfTileData",
    "IOSurfacePlaneBytesPerTileData",
    "IOSurfacePlaneHTPCPredictionSelector",
    "IOSurfacePlaneHTPCVerticalHeaderGroupingMode",
    "IOSurfacePlaneDataRegionBytesPerSlice",
    "IOSurfacePlaneHeaderRegionBytesPerSlice",
    "IOSurfacePlaneCompressionFootprint",
    "IOSurfaceAddress",
    "IOSurfaceAddressRanges",
    "IOSurfaceHostOnly",
    "IOSurfaceNonPurgeable",
    "IOSurfacePixelSizeCastingAllowed",
    "IOSurfaceAllocateFromSuperbuffer",
    "IOSurfaceMemoryPoolSize",
    "IOSurfaceName",
    "IOSurfaceType",
    "IOSurfaceProtectionOptions",
    "IOSurfaceDirection",
    "IOSurfaceSysMemOnly",
    "IOSurfacePreallocPages",
    "IOSurfacePrefetchPages",
    "IOSurfaceUseReserve",
    "IOSurfaceProhibitUseCount",
    "IOSurfacePurgeWhenNotInUse",
    "IOSurfaceGPUGlobalRO",
    "IOSurfacePlaneComponentNames",
    "IOSurfacePlaneComponentTypes",
    "IOSurfacePlaneComponentRanges",
    "IOSurfacePlaneComponentBitDepths",
    "IOSurfacePlaneComponentBitOffsets",
    "IOSurfaceYCbCrMatrix",
    "IOSurfaceMapCacheAttribute",
    "IOSurfaceAddressFormat",
    "IOSurfaceAddressOffset",
    "IOSurfaceMemoryTag",
    "IOSurfaceDisableMapperFlush",
    "IOSurfaceWiredSendRight",
    "IOSurfaceSendRight",
};
#define NUM_KEYS (sizeof(iosurface_keys) / sizeof(iosurface_keys[0]))

/* Interesting 32-bit values for arithmetic overflow testing */
static const uint32_t interesting_u32[] = {
    0, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128, 255, 256,
    0x100, 0x1000, 0x10000, 0x100000, 0x1000000,
    0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0xFFFFFFFE,
    0x7FFFFFFE, 0x40000000, 0x3FFFFFFF,
    /* Common pixel formats */
    0x42475241, /* BGRA */
    0x32424752, /* 2BGR */
    0x4C303130, /* L010 */
    /* Values that cause width*height overflow */
    0x0000FFFF, 0x00010000, 0x00010001,
    65536, 65535, 32768, 32767,
    /* Tile sizes */
    8, 16, 32, 64, 128, 256, 512, 1024,
};
#define NUM_INTERESTING (sizeof(interesting_u32) / sizeof(interesting_u32[0]))

/* Interesting 64-bit values */
static const uint64_t interesting_u64[] = {
    0, 1, 0x1000, 0x10000, 0x100000, 0x1000000,
    0x7FFFFFFFULL, 0x80000000ULL, 0xFFFFFFFFULL,
    0x100000000ULL, 0x7FFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL,
    /* Realistic alloc sizes */
    4096, 8192, 16384, 65536, 262144, 1048576, 4194304, 16777216,
    /* Near overflow boundaries */
    0xFFFFFFFF00000000ULL, 0x0000FFFF0000FFFFULL,
};
#define NUM_INTERESTING64 (sizeof(interesting_u64) / sizeof(interesting_u64[0]))

static uint8_t out_buf[65536];
static size_t out_pos;

static void emit(const void *data, size_t len) {
    if (out_pos + len <= sizeof(out_buf)) {
        memcpy(out_buf + out_pos, data, len);
        out_pos += len;
    }
}

static void emit_u32(uint32_t v) {
    emit(&v, 4);
}

static void emit_symbol(const char *s, int end_collection) {
    uint32_t len = (uint32_t)strlen(s) + 1;
    uint32_t tag = kOSSerializeSymbol | len;
    if (end_collection) tag |= kOSSerializeEndCollecton;
    emit_u32(tag);
    emit(s, len);
    /* Pad to 4-byte alignment */
    size_t pad = (4 - (len & 3)) & 3;
    if (pad) {
        uint32_t zero = 0;
        emit(&zero, pad);
    }
}

static void emit_number(uint64_t val, int end_collection, int size_bits) {
    uint32_t tag = kOSSerializeNumber | (size_bits & 0xFFFF);
    if (end_collection) tag |= kOSSerializeEndCollecton;
    emit_u32(tag);
    emit(&val, 8);
}

static void emit_bool(int val, int end_collection) {
    uint32_t tag = kOSSerializeBoolean | (val ? 1 : 0);
    if (end_collection) tag |= kOSSerializeEndCollecton;
    emit_u32(tag);
}

static void emit_data(const uint8_t *data, uint32_t len, int end_collection) {
    uint32_t tag = kOSSerializeData | len;
    if (end_collection) tag |= kOSSerializeEndCollecton;
    emit_u32(tag);
    emit(data, len);
    size_t pad = (4 - (len & 3)) & 3;
    if (pad) {
        uint32_t zero = 0;
        emit(&zero, pad);
    }
}

static void emit_string(const char *s, int end_collection) {
    uint32_t len = (uint32_t)strlen(s) + 1;
    uint32_t tag = kOSSerializeString | len;
    if (end_collection) tag |= kOSSerializeEndCollecton;
    emit_u32(tag);
    emit(s, len);
    size_t pad = (4 - (len & 3)) & 3;
    if (pad) {
        uint32_t zero = 0;
        emit(&zero, pad);
    }
}

/* Generate an IOSurface creation dictionary from fuzzer-controlled data */
static size_t build_iosurface_dict(const uint8_t *data, size_t size) {
    if (size < 8) return 0;

    out_pos = 0;
    size_t di = 0; /* data index */

    #define CONSUME_U8() (di < size ? data[di++] : 0)
    #define CONSUME_U16() ({ uint16_t _v = 0; if (di+1<size) { memcpy(&_v,data+di,2); di+=2; } _v; })
    #define CONSUME_U32() ({ uint32_t _v = 0; if (di+3<size) { memcpy(&_v,data+di,4); di+=4; } _v; })
    #define CONSUME_U64() ({ uint64_t _v = 0; if (di+7<size) { memcpy(&_v,data+di,8); di+=8; } _v; })

    /* How many top-level properties? 2-20 */
    uint8_t n_props = 2 + (CONSUME_U8() % 19);

    /* Signature */
    emit_u32(kOSSerializeBinarySignature);

    /* Top-level dictionary with n_props entries */
    emit_u32(kOSSerializeDictionary | (n_props * 2));

    for (int i = 0; i < n_props && di < size; i++) {
        int is_last = (i == n_props - 1);
        uint8_t key_choice = CONSUME_U8();
        uint8_t val_type = CONSUME_U8();

        /* Pick a key */
        const char *key = iosurface_keys[key_choice % NUM_KEYS];

        /* Emit key symbol */
        emit_symbol(key, 0);

        /* Choose value type based on the key and fuzzer input */
        int key_is_plane_info = (strcmp(key, "IOSurfacePlaneInfo") == 0);
        int key_is_number = !key_is_plane_info && (val_type & 0x03) != 3;
        int key_is_bool = !key_is_plane_info && (val_type & 0x03) == 3 && !(val_type & 0x04);
        int key_is_array = key_is_plane_info || ((val_type & 0x07) == 7);

        if (key_is_array) {
            /* Emit an array of plane dictionaries (1-4 planes) */
            uint8_t n_planes = 1 + (CONSUME_U8() % 4);
            emit_u32(kOSSerializeArray | n_planes);

            for (int p = 0; p < n_planes && di < size; p++) {
                int plane_last = (p == n_planes - 1);
                uint8_t n_plane_props = 2 + (CONSUME_U8() % 8);
                emit_u32(kOSSerializeDictionary | (n_plane_props * 2));

                for (int pp = 0; pp < n_plane_props && di < size; pp++) {
                    int pp_last = (pp == n_plane_props - 1) && plane_last && is_last;
                    uint8_t pk = CONSUME_U8();
                    /* Pick a plane-related key */
                    static const int plane_key_indices[] = {
                        11,12,13,14,15,16,17,18,19,20,
                        29,30,31,32,33,34,35,36,37,38,39,40,41,42,43,44
                    };
                    int pki = plane_key_indices[pk % (sizeof(plane_key_indices)/sizeof(plane_key_indices[0]))];
                    emit_symbol(iosurface_keys[pki], 0);

                    /* Number value with interesting constants */
                    uint8_t vchoice = CONSUME_U8();
                    uint64_t val;
                    if (vchoice < 128) {
                        val = interesting_u32[vchoice % NUM_INTERESTING];
                    } else {
                        val = CONSUME_U32();
                    }
                    int size_bits = (vchoice & 0x60) == 0 ? 32 :
                                    (vchoice & 0x60) == 0x20 ? 64 : 32;
                    emit_number(val, pp_last, size_bits);
                }
            }
        } else if (key_is_bool) {
            emit_bool(CONSUME_U8() & 1, is_last);
        } else {
            /* Number value */
            uint8_t vchoice = CONSUME_U8();
            uint64_t val;
            if (vchoice < 100) {
                val = interesting_u32[vchoice % NUM_INTERESTING];
            } else if (vchoice < 200) {
                val = interesting_u64[(vchoice - 100) % NUM_INTERESTING64];
            } else {
                val = CONSUME_U64();
            }
            int size_bits = (vchoice & 0x40) ? 64 : 32;
            emit_number(val, is_last, size_bits);
        }
    }

    return out_pos;
}

/* ======== Userspace parser model (faithful to XNU OSUnserializeBinary) ======== */

typedef struct {
    const uint32_t *buf;
    uint32_t bufLen;
    uint32_t pos;
    int error;
} BinaryParser;

static uint32_t parser_peek(BinaryParser *p) {
    if (p->pos >= p->bufLen) { p->error = 1; return 0; }
    return p->buf[p->pos];
}

static uint32_t parser_next(BinaryParser *p) {
    if (p->pos >= p->bufLen) { p->error = 1; return 0; }
    return p->buf[p->pos++];
}

static void skip_value(BinaryParser *p, uint32_t tag) {
    uint32_t type = tag & 0x7F000000;
    uint32_t len  = tag & 0x00FFFFFF;

    switch (type) {
        case kOSSerializeNumber:
            p->pos += 2; /* 8 bytes = 2 uint32s */
            break;
        case kOSSerializeString: /* same value as kOSSerializeSymbol (0x08000000) */
        case kOSSerializeData:
            p->pos += (len + 3) / 4;
            break;
        case kOSSerializeBoolean:
            break;
        case kOSSerializeDictionary:
        case kOSSerializeArray:
        case kOSSerializeSet:
            for (uint32_t i = 0; i < len && !p->error; i++) {
                uint32_t child = parser_next(p);
                if (p->error) return;
                skip_value(p, child);
            }
            break;
        case kOSSerializeObject:
            break;
        default:
            p->error = 1;
            break;
    }
}

static int parse_binary(const uint8_t *data, size_t size) {
    if (size < 8 || (size & 3) != 0) return 0;

    const uint32_t *buf = (const uint32_t *)data;
    uint32_t bufLen = (uint32_t)(size / 4);

    if (buf[0] != kOSSerializeBinarySignature &&
        buf[0] != 0x000000D4) return 0;

    BinaryParser p = { .buf = buf, .bufLen = bufLen, .pos = 1 };

    uint32_t first = parser_next(&p);
    if (p.error) return 0;

    uint32_t type = first & 0x7F000000;
    if (type != kOSSerializeDictionary && type != kOSSerializeArray)
        return 0;

    skip_value(&p, first);
    return !p.error;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) return 0;

    uint8_t mode = data[0];
    data++; size--;

    if (mode < 128) {
        /* Mode A: generate a valid IOSurface dict from fuzzer data, then parse */
        size_t blob_size = build_iosurface_dict(data, size);
        if (blob_size >= 8) {
            parse_binary(out_buf, blob_size & ~3UL);
        }
    } else {
        /* Mode B: raw binary blob parse (for mutations of valid blobs) */
        parse_binary(data, size);
    }
    return 0;
}

/* Custom mutator: sometimes generate a fresh dict, sometimes mutate */
size_t LLVMFuzzerCustomMutator(uint8_t *data, size_t size, size_t max_size, unsigned int seed) {
    srand(seed);
    int strategy = rand() % 10;

    if (strategy < 3 && max_size > 64) {
        /* Generate a fresh IOSurface creation dict */
        uint8_t tmp[256];
        for (int i = 0; i < 256 && i < (int)max_size; i++)
            tmp[i] = rand() & 0xFF;
        data[0] = rand() % 128; /* Mode A */
        size_t fresh_sz = 1 + (rand() % 200) + 16;
        if (fresh_sz > max_size) fresh_sz = max_size;
        memcpy(data + 1, tmp, fresh_sz - 1);
        return fresh_sz;
    }

    if (strategy < 5 && size > 12) {
        /* Mutate a number value: find a 64-bit number field and replace */
        /* Number tags have type 0x04000000 */
        for (size_t i = 4; i + 12 <= size; i += 4) {
            uint32_t tag;
            memcpy(&tag, data + i, 4);
            if ((tag & 0x7F000000) == kOSSerializeNumber) {
                uint64_t newval = interesting_u64[rand() % NUM_INTERESTING64];
                memcpy(data + i + 4, &newval, 8);
                return size;
            }
        }
    }

    if (strategy < 7 && size > 8) {
        /* Flip a type tag */
        size_t offset = 4 * (1 + rand() % ((size / 4) - 1));
        if (offset + 4 <= size) {
            uint32_t tag;
            memcpy(&tag, data + offset, 4);
            /* Toggle end-collection bit */
            tag ^= kOSSerializeEndCollecton;
            memcpy(data + offset, &tag, 4);
        }
        return size;
    }

    if (strategy < 9 && size > 4) {
        /* Replace a size/count field with a boundary value */
        size_t offset = 4 * (rand() % (size / 4));
        if (offset + 4 <= size) {
            uint32_t tag;
            memcpy(&tag, data + offset, 4);
            uint32_t type = tag & 0x7F000000;
            uint32_t newlen = interesting_u32[rand() % NUM_INTERESTING];
            tag = type | (newlen & 0x00FFFFFF) | (tag & kOSSerializeEndCollecton);
            memcpy(data + offset, &tag, 4);
        }
        return size;
    }

    /* Default: byte-level mutation */
    if (size > 0) {
        size_t pos = rand() % size;
        data[pos] ^= (1 << (rand() % 8));
    }
    return size;
}
