/*
 * struct_aware_binary_fuzz.c — Structure-aware OSUnserializeBinary fuzzer
 *
 * Generates valid-ish binary serialization blobs that pass the kernel's
 * signature check and type validation, then mutates structurally to find
 * bugs in the parsing logic. This targets the ACTUAL sandbox-reachable
 * attack surface: IOSurface selectors 9/10/11 (set/get/remove_value)
 * which use OSUnserializeBinary, NOT OSUnserializeXML.
 *
 * Build (macOS arm64e, SIP-compatible):
 *   clang -g -O1 -fsanitize=fuzzer,address,undefined \
 *     -DFUZZ_TARGET=1 struct_aware_binary_fuzz.c \
 *     -o struct_aware_binary_fuzz
 *
 * Run:
 *   mkdir -p corpus_struct seeds_struct
 *   ./struct_aware_binary_fuzz corpus_struct seeds_struct \
 *     -max_len=8192 -timeout=5 -jobs=4 -workers=4
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

/* ---- XNU OSUnserializeBinary constants (from xnu source) ---- */
#define kOSSerializeBinarySignature     0x000000D3
#define kOSSerializeIndexedBinarySignature 0x000000D4

#define kOSSerializeDictionary   0x01000000
#define kOSSerializeArray        0x02000000
#define kOSSerializeSet          0x03000000
#define kOSSerializeNumber       0x04000000
#define kOSSerializeString       0x05000000
#define kOSSerializeData         0x06000000
#define kOSSerializeBoolean      0x07000000
#define kOSSerializeObject       0x08000000
#define kOSSerializeTypeMask     0x7F000000
#define kOSSerializeDataMask     0x00FFFFFF
#define kOSSerializeEndCollecton  0x80000000  /* note: XNU typo preserved */

#define STACK_CAPACITY_MAX 64

/* ---- Minimal faithful parser (mirrors kernel logic) ---- */

typedef struct {
    uint32_t type;
    uint32_t data;
    int is_end;
} ParsedTag;

typedef struct {
    const uint8_t *buf;
    size_t len;
    size_t pos;
    int obj_count;
    int stack_depth;
    int error;
} ParserState;

static int parser_init(ParserState *ps, const uint8_t *data, size_t size) {
    if (size < 8) return -1;
    ps->buf = data;
    ps->len = size;
    ps->pos = 0;
    ps->obj_count = 0;
    ps->stack_depth = 0;
    ps->error = 0;

    uint32_t sig;
    memcpy(&sig, data, 4);
    if (sig != kOSSerializeBinarySignature && sig != kOSSerializeIndexedBinarySignature)
        return -1;
    ps->pos = 4;
    return 0;
}

static int parser_next_tag(ParserState *ps, ParsedTag *tag) {
    if (ps->pos + 4 > ps->len) { ps->error = 1; return -1; }
    uint32_t raw;
    memcpy(&raw, ps->buf + ps->pos, 4);
    ps->pos += 4;

    tag->type = raw & kOSSerializeTypeMask;
    tag->data = raw & kOSSerializeDataMask;
    tag->is_end = (raw & kOSSerializeEndCollecton) != 0;
    return 0;
}

static int parser_skip_value(ParserState *ps, ParsedTag *tag) {
    uint32_t type = tag->type;
    uint32_t count = tag->data;

    switch (type) {
    case kOSSerializeDictionary:
    case kOSSerializeArray:
    case kOSSerializeSet:
        if (ps->stack_depth >= STACK_CAPACITY_MAX) { ps->error = 1; return -1; }
        ps->stack_depth++;
        break;

    case kOSSerializeNumber:
        /* Numbers always consume 8 bytes of payload */
        if (ps->pos + 8 > ps->len) { ps->error = 1; return -1; }
        ps->pos += 8;
        break;

    case kOSSerializeString:
        if (ps->pos + count > ps->len) { ps->error = 1; return -1; }
        ps->pos += count;
        /* Align to 4 bytes */
        ps->pos = (ps->pos + 3) & ~(size_t)3;
        break;

    case kOSSerializeData:
        if (ps->pos + count > ps->len) { ps->error = 1; return -1; }
        ps->pos += count;
        ps->pos = (ps->pos + 3) & ~(size_t)3;
        break;

    case kOSSerializeBoolean:
        /* No payload */
        break;

    case kOSSerializeObject:
        /* Back-reference — no payload, just an index */
        break;

    default:
        ps->error = 1;
        return -1;
    }

    ps->obj_count++;

    if (tag->is_end && ps->stack_depth > 0)
        ps->stack_depth--;

    return 0;
}

/* Walk the entire blob, return 0 if structurally valid */
static int parse_full(const uint8_t *data, size_t size) {
    ParserState ps;
    if (parser_init(&ps, data, size) != 0) return -1;

    int max_objects = 1024;
    while (ps.pos < ps.len && ps.obj_count < max_objects) {
        ParsedTag tag;
        if (parser_next_tag(&ps, &tag) != 0) break;
        if (parser_skip_value(&ps, &tag) != 0) break;
    }

    return ps.error ? -1 : 0;
}

/* ---- Structure-aware seed generator ---- */

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
} BlobBuilder;

static void bb_init(BlobBuilder *bb, size_t cap) {
    bb->data = (uint8_t *)malloc(cap);
    bb->len = 0;
    bb->cap = cap;
}

static void bb_append_u32(BlobBuilder *bb, uint32_t v) {
    if (bb->len + 4 > bb->cap) return;
    memcpy(bb->data + bb->len, &v, 4);
    bb->len += 4;
}

static void bb_append_u64(BlobBuilder *bb, uint64_t v) {
    if (bb->len + 8 > bb->cap) return;
    memcpy(bb->data + bb->len, &v, 8);
    bb->len += 8;
}

static void bb_append_str(BlobBuilder *bb, const char *s) {
    size_t slen = strlen(s) + 1; /* include null */
    if (bb->len + slen > bb->cap) return;
    memcpy(bb->data + bb->len, s, slen);
    bb->len += slen;
    /* Pad to 4-byte alignment */
    while (bb->len & 3) {
        if (bb->len >= bb->cap) return;
        bb->data[bb->len++] = 0;
    }
}

static void bb_append_data(BlobBuilder *bb, const uint8_t *d, size_t dlen) {
    if (bb->len + dlen > bb->cap) return;
    memcpy(bb->data + bb->len, d, dlen);
    bb->len += dlen;
    while (bb->len & 3) {
        if (bb->len >= bb->cap) return;
        bb->data[bb->len++] = 0;
    }
}

static void bb_free(BlobBuilder *bb) {
    free(bb->data);
    bb->data = NULL;
    bb->len = bb->cap = 0;
}

/*
 * Generate a valid {key: value} dictionary blob.
 * variant selects different shapes the kernel parses.
 */
static void generate_seed(BlobBuilder *bb, int variant) {
    bb_append_u32(bb, kOSSerializeBinarySignature);

    switch (variant) {
    case 0: /* Simple dict with string key → number value */
        bb_append_u32(bb, kOSSerializeDictionary | 1);
        bb_append_u32(bb, kOSSerializeString | 4);
        bb_append_str(bb, "key");
        bb_append_u32(bb, kOSSerializeNumber | 64 | kOSSerializeEndCollecton);
        bb_append_u64(bb, 0x4141414141414141ULL);
        break;

    case 1: /* Dict with string key → string value */
        bb_append_u32(bb, kOSSerializeDictionary | 1);
        bb_append_u32(bb, kOSSerializeString | 4);
        bb_append_str(bb, "key");
        bb_append_u32(bb, kOSSerializeString | 6 | kOSSerializeEndCollecton);
        bb_append_str(bb, "value");
        break;

    case 2: /* Dict with string key → data value */
        bb_append_u32(bb, kOSSerializeDictionary | 1);
        bb_append_u32(bb, kOSSerializeString | 4);
        bb_append_str(bb, "key");
        {
            uint8_t blob[16] = {0xDE,0xAD,0xBE,0xEF,0xCA,0xFE,0xBA,0xBE,
                                0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88};
            bb_append_u32(bb, kOSSerializeData | 16 | kOSSerializeEndCollecton);
            bb_append_data(bb, blob, 16);
        }
        break;

    case 3: /* Dict with string key → boolean */
        bb_append_u32(bb, kOSSerializeDictionary | 1);
        bb_append_u32(bb, kOSSerializeString | 4);
        bb_append_str(bb, "key");
        bb_append_u32(bb, kOSSerializeBoolean | 1 | kOSSerializeEndCollecton);
        break;

    case 4: /* Dict with string key → nested dict */
        bb_append_u32(bb, kOSSerializeDictionary | 1);
        bb_append_u32(bb, kOSSerializeString | 7);
        bb_append_str(bb, "nested");
        bb_append_u32(bb, kOSSerializeDictionary | 1 | kOSSerializeEndCollecton);
        bb_append_u32(bb, kOSSerializeString | 2);
        bb_append_str(bb, "a");
        bb_append_u32(bb, kOSSerializeNumber | 32 | kOSSerializeEndCollecton);
        bb_append_u64(bb, 42);
        break;

    case 5: /* Dict with string key → array of numbers */
        bb_append_u32(bb, kOSSerializeDictionary | 1);
        bb_append_u32(bb, kOSSerializeString | 4);
        bb_append_str(bb, "arr");
        bb_append_u32(bb, kOSSerializeArray | 3 | kOSSerializeEndCollecton);
        bb_append_u32(bb, kOSSerializeNumber | 64);
        bb_append_u64(bb, 1);
        bb_append_u32(bb, kOSSerializeNumber | 64);
        bb_append_u64(bb, 2);
        bb_append_u32(bb, kOSSerializeNumber | 64 | kOSSerializeEndCollecton);
        bb_append_u64(bb, 3);
        break;

    case 6: /* Object back-reference */
        bb_append_u32(bb, kOSSerializeDictionary | 2);
        bb_append_u32(bb, kOSSerializeString | 2);
        bb_append_str(bb, "a");
        bb_append_u32(bb, kOSSerializeNumber | 64);
        bb_append_u64(bb, 0xBBBBBBBBBBBBBBBBULL);
        bb_append_u32(bb, kOSSerializeString | 2);
        bb_append_str(bb, "b");
        bb_append_u32(bb, kOSSerializeObject | 1 | kOSSerializeEndCollecton); /* ref obj #1 */
        break;

    case 7: /* Deeply nested (stress stack) */
        bb_append_u32(bb, kOSSerializeDictionary | 1);
        bb_append_u32(bb, kOSSerializeString | 2);
        bb_append_str(bb, "d");
        for (int i = 0; i < 60; i++) {
            bb_append_u32(bb, kOSSerializeDictionary | 1);
            bb_append_u32(bb, kOSSerializeString | 2);
            bb_append_str(bb, "d");
        }
        /* Innermost value */
        bb_append_u32(bb, kOSSerializeNumber | 32 | kOSSerializeEndCollecton);
        bb_append_u64(bb, 0xDEAD);
        /* Close all 60 nested + outermost */
        break;

    case 8: /* Indexed binary signature variant */
        bb->len = 0; /* Reset — we write different signature */
        bb_append_u32(bb, kOSSerializeIndexedBinarySignature);
        bb_append_u32(bb, kOSSerializeDictionary | 1);
        bb_append_u32(bb, kOSSerializeString | 4);
        bb_append_str(bb, "idx");
        bb_append_u32(bb, kOSSerializeNumber | 64 | kOSSerializeEndCollecton);
        bb_append_u64(bb, 0xCCCCCCCCCCCCCCCCULL);
        break;

    case 9: /* Large string (near page boundary) */
        bb_append_u32(bb, kOSSerializeDictionary | 1);
        bb_append_u32(bb, kOSSerializeString | 4);
        bb_append_str(bb, "big");
        {
            size_t biglen = 4000;
            bb_append_u32(bb, kOSSerializeData | (uint32_t)biglen | kOSSerializeEndCollecton);
            uint8_t *big = (uint8_t *)calloc(1, biglen);
            if (big) {
                memset(big, 'A', biglen);
                bb_append_data(bb, big, biglen);
                free(big);
            }
        }
        break;

    default:
        /* Minimal valid: empty dict */
        bb_append_u32(bb, kOSSerializeDictionary | 0 | kOSSerializeEndCollecton);
        break;
    }
}

/* ---- Custom mutator for libFuzzer ---- */

/*
 * Structure-aware mutations:
 * 1. Corrupt a type tag (change collection type, flip end bit)
 * 2. Corrupt a count/size field
 * 3. Insert a new tag+value at a random position
 * 4. Flip the indexed/normal signature
 * 5. Corrupt number payload
 * 6. Set object reference to OOB index
 * 7. Set string length to exceed remaining buffer
 * 8. Stack depth attack (many nested collections without end)
 */

#ifdef FUZZ_TARGET

size_t LLVMFuzzerCustomMutator(uint8_t *data, size_t size,
                                size_t max_size, unsigned int seed) {
    if (size < 8) {
        /* Generate a fresh seed */
        BlobBuilder bb;
        bb_init(&bb, max_size);
        generate_seed(&bb, seed % 11);
        size_t out = bb.len < max_size ? bb.len : max_size;
        memcpy(data, bb.data, out);
        bb_free(&bb);
        return out;
    }

    /* Pick a mutation strategy */
    int strategy = seed % 12;
    uint32_t tmp;

    switch (strategy) {
    case 0: /* Flip signature between normal and indexed */
        memcpy(&tmp, data, 4);
        if (tmp == kOSSerializeBinarySignature)
            tmp = kOSSerializeIndexedBinarySignature;
        else
            tmp = kOSSerializeBinarySignature;
        memcpy(data, &tmp, 4);
        break;

    case 1: /* Corrupt a random 4-byte-aligned word (type/size field) */
        if (size >= 8) {
            size_t off = 4 + ((seed >> 8) % ((size - 4) / 4)) * 4;
            if (off + 4 <= size) {
                memcpy(&tmp, data + off, 4);
                /* Randomly change type bits */
                uint32_t new_type = ((seed >> 16) % 9) << 24;
                tmp = (tmp & 0x00FFFFFF) | new_type;
                /* Maybe flip end bit */
                if ((seed >> 24) & 1)
                    tmp ^= kOSSerializeEndCollecton;
                memcpy(data + off, &tmp, 4);
            }
        }
        break;

    case 2: /* Set a data/string length to a large value */
        if (size >= 8) {
            size_t off = 4 + ((seed >> 8) % ((size - 4) / 4)) * 4;
            if (off + 4 <= size) {
                memcpy(&tmp, data + off, 4);
                uint32_t type = tmp & kOSSerializeTypeMask;
                if (type == kOSSerializeString || type == kOSSerializeData) {
                    /* Set size to something that overflows remaining buffer */
                    uint32_t bad_size = (uint32_t)(size - off) + ((seed >> 16) % 4096);
                    tmp = (tmp & 0xFF000000) | (bad_size & 0x00FFFFFF);
                    memcpy(data + off, &tmp, 4);
                }
            }
        }
        break;

    case 3: /* Set object reference to high index */
        if (size >= 8) {
            size_t off = 4 + ((seed >> 8) % ((size - 4) / 4)) * 4;
            if (off + 4 <= size) {
                uint32_t oob_ref = kOSSerializeObject | ((seed >> 16) % 1024);
                if ((seed >> 24) & 1) oob_ref |= kOSSerializeEndCollecton;
                memcpy(data + off, &oob_ref, 4);
            }
        }
        break;

    case 4: /* Corrupt number payload */
        if (size >= 16) {
            size_t off = 8 + ((seed >> 8) % ((size - 8) / 8)) * 8;
            if (off + 8 <= size) {
                uint64_t val;
                switch ((seed >> 16) % 4) {
                case 0: val = 0; break;
                case 1: val = 0xFFFFFFFFFFFFFFFFULL; break;
                case 2: val = 0x8000000000000000ULL; break;
                default: val = (uint64_t)(seed >> 8) * 0x0101010101010101ULL; break;
                }
                memcpy(data + off, &val, 8);
            }
        }
        break;

    case 5: /* Remove end-collection bits to unbalance stack */
        for (size_t off = 4; off + 4 <= size; off += 4) {
            memcpy(&tmp, data + off, 4);
            if (tmp & kOSSerializeEndCollecton) {
                tmp &= ~kOSSerializeEndCollecton;
                memcpy(data + off, &tmp, 4);
                break; /* Just remove one */
            }
        }
        break;

    case 6: /* Add extra end-collection bits */
        if (size >= 8) {
            size_t off = 4 + ((seed >> 8) % ((size - 4) / 4)) * 4;
            if (off + 4 <= size) {
                memcpy(&tmp, data + off, 4);
                tmp |= kOSSerializeEndCollecton;
                memcpy(data + off, &tmp, 4);
            }
        }
        break;

    case 7: /* Truncate at a random 4-byte boundary */
        if (size > 8) {
            size_t new_size = 4 + ((seed >> 8) % ((size - 4) / 4)) * 4;
            if (new_size < 8) new_size = 8;
            if (new_size < size) size = new_size;
        }
        break;

    case 8: /* Insert a collection tag to deepen nesting */
        if (size + 8 <= max_size && size >= 8) {
            size_t off = 4 + ((seed >> 8) % ((size - 4) / 4)) * 4;
            memmove(data + off + 4, data + off, size - off);
            uint32_t coll_types[] = {kOSSerializeDictionary, kOSSerializeArray, kOSSerializeSet};
            uint32_t tag = coll_types[(seed >> 16) % 3] | ((seed >> 20) % 64);
            memcpy(data + off, &tag, 4);
            size += 4;
        }
        break;

    case 9: /* Byte-level flip (fall through to libFuzzer default) */
        if (size > 0) {
            size_t byte_off = (seed >> 8) % size;
            data[byte_off] ^= (uint8_t)(1 << ((seed >> 16) % 8));
        }
        break;

    case 10: /* Zero out a chunk */
        if (size > 8) {
            size_t off = (seed >> 8) % (size - 4);
            size_t zlen = (seed >> 16) % 32 + 1;
            if (off + zlen > size) zlen = size - off;
            memset(data + off, 0, zlen);
        }
        break;

    case 11: /* Replace with fresh structured seed */
        {
            BlobBuilder bb;
            bb_init(&bb, max_size);
            generate_seed(&bb, (seed >> 8) % 11);
            size_t out = bb.len < max_size ? bb.len : max_size;
            memcpy(data, bb.data, out);
            size = out;
            bb_free(&bb);
        }
        break;
    }

    return size;
}

/* ---- The actual fuzz target ---- */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8 || size > 65536) return 0;

    /* Verify signature — the kernel rejects anything else immediately */
    uint32_t sig;
    memcpy(&sig, data, 4);
    if (sig != kOSSerializeBinarySignature && sig != kOSSerializeIndexedBinarySignature)
        return 0;

    /* Parse the blob — this exercises the same code paths as the kernel */
    parse_full(data, size);

    return 0;
}

#else
/* Standalone seed generator */
int main(int argc, char **argv) {
    const char *outdir = argc > 1 ? argv[1] : "seeds_struct";
    char path[256];

    for (int i = 0; i < 11; i++) {
        BlobBuilder bb;
        bb_init(&bb, 8192);
        generate_seed(&bb, i);

        snprintf(path, sizeof(path), "%s/seed_%02d.bin", outdir, i);
        FILE *f = fopen(path, "wb");
        if (f) {
            fwrite(bb.data, 1, bb.len, f);
            fclose(f);
            printf("Wrote %s (%zu bytes)\n", path, bb.len);
        }
        bb_free(&bb);
    }
    return 0;
}
#endif
