/*
 * IOSurface handler-level harness
 * Models s_set_value / s_get_value / s_remove_value logic post-parse
 * Focuses on type confusion and object lifetime bugs
 */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

#define kOSSerializeBinarySignature     0x000000D3
#define kOSSerializeIndexedBinarySignature 0x000000D4
#define kOSSerializeDictionary   0x01000000
#define kOSSerializeArray        0x02000000
#define kOSSerializeSet          0x03000000
#define kOSSerializeNumber       0x04000000
#define kOSSerializeSymbol       0x08000000
#define kOSSerializeString       0x09000000
#define kOSSerializeData         0x0A000000
#define kOSSerializeBoolean      0x0B000000
#define kOSSerializeObject       0x0C000000
#define kOSSerializeEndCollecton 0x80000000
#define kOSSerializeTypeMask     0x7F000000
#define kOSSerializeDataMask     0x00FFFFFF
#define STACK_MAX 64
#define OBJS_CAP_MAX (16 * 1024 * 1024)

static uint32_t get32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static size_t align4(size_t n) { return (n + 3) & ~(size_t)3; }

enum ObjType { OBJ_DICT, OBJ_ARRAY, OBJ_SET, OBJ_NUMBER, OBJ_SYMBOL, OBJ_STRING, OBJ_DATA, OBJ_BOOLEAN };

typedef struct SimObj {
    enum ObjType otype;
    uint32_t refcnt;
    size_t dlen;
    uint8_t *data;
    struct SimObj **children;
    uint32_t child_count;
    uint32_t child_cap;
} SimObj;

static SimObj *obj_alloc(enum ObjType t, const uint8_t *data, size_t dlen) {
    SimObj *o = calloc(1, sizeof(SimObj));
    if (!o) return NULL;
    o->otype = t; o->refcnt = 1; o->dlen = dlen;
    if (dlen > 0 && data) {
        o->data = malloc(dlen);
        if (!o->data) { free(o); return NULL; }
        memcpy(o->data, data, dlen);
    }
    return o;
}

static void obj_retain(SimObj *o) { if (o) o->refcnt++; }

static void obj_release(SimObj *o) {
    if (!o || --o->refcnt > 0) return;
    for (uint32_t i = 0; i < o->child_count; i++)
        if (o->children[i]) obj_release(o->children[i]);
    free(o->children);
    free(o->data);
    free(o);
}

static int obj_add_child(SimObj *parent, SimObj *child) {
    if (parent->child_count >= parent->child_cap) {
        uint32_t nc = parent->child_cap + 16;
        SimObj **nb = realloc(parent->children, nc * sizeof(SimObj*));
        if (!nb) return -1;
        memset(nb + parent->child_cap, 0, (nc - parent->child_cap) * sizeof(SimObj*));
        parent->children = nb;
        parent->child_cap = nc;
    }
    parent->children[parent->child_count++] = child;
    if (child) obj_retain(child);
    return 0;
}

static SimObj *obj_get_element(SimObj *o, uint32_t idx) {
    if (!o) return NULL;
    if (o->otype == OBJ_DICT || o->otype == OBJ_ARRAY) {
        if (idx < o->child_count) return o->children[idx];
    }
    return NULL;
}

static const char *obj_get_cstring(SimObj *o) {
    if (!o || !o->data || o->dlen == 0) return NULL;
    if (o->data[o->dlen - 1] != '\0') return NULL;
    return (const char *)o->data;
}

#define MAX_VALUES 64
typedef struct {
    char *keys[MAX_VALUES];
    SimObj *values[MAX_VALUES];
    uint32_t count;
} ValueStore;

static ValueStore g_store = {0};

static void store_set(const char *key, SimObj *val) {
    for (uint32_t i = 0; i < g_store.count; i++) {
        if (strcmp(g_store.keys[i], key) == 0) {
            obj_release(g_store.values[i]);
            g_store.values[i] = val;
            obj_retain(val);
            return;
        }
    }
    if (g_store.count < MAX_VALUES) {
        g_store.keys[g_store.count] = strdup(key);
        g_store.values[g_store.count] = val;
        obj_retain(val);
        g_store.count++;
    }
}

static SimObj *store_get(const char *key) {
    for (uint32_t i = 0; i < g_store.count; i++)
        if (strcmp(g_store.keys[i], key) == 0) return g_store.values[i];
    return NULL;
}

static void store_remove(const char *key) {
    for (uint32_t i = 0; i < g_store.count; i++) {
        if (strcmp(g_store.keys[i], key) == 0) {
            free(g_store.keys[i]);
            obj_release(g_store.values[i]);
            g_store.keys[i] = g_store.keys[g_store.count - 1];
            g_store.values[i] = g_store.values[g_store.count - 1];
            g_store.count--;
            return;
        }
    }
}

static void store_clear(void) {
    for (uint32_t i = 0; i < g_store.count; i++) {
        free(g_store.keys[i]);
        obj_release(g_store.values[i]);
    }
    g_store.count = 0;
}

typedef struct { uint32_t type; uint32_t remaining; int need_key; SimObj *obj; } StackEntry;

static SimObj *parse_binary(const uint8_t *buf, size_t len) {
    if (len < 8) return NULL;
    uint32_t sig = get32(buf);
    int indexed = 0;
    if (sig == kOSSerializeBinarySignature) indexed = 0;
    else if (sig == kOSSerializeIndexedBinarySignature) indexed = 1;
    else return NULL;

    SimObj **objs = NULL;
    uint32_t objs_count = 0, objs_cap = 0;
    StackEntry stack[STACK_MAX];
    int sdepth = 0;
    size_t pos = 4;
    SimObj *result = NULL;
    SimObj *sym_pending = NULL;

#define OBJS_ADD(o) do { \
    if (objs_count >= objs_cap) { \
        uint32_t nc = objs_cap + 64; \
        SimObj **nb = realloc(objs, nc * sizeof(SimObj*)); \
        if (!nb) goto fail; \
        memset(nb + objs_cap, 0, (nc - objs_cap) * sizeof(SimObj*)); \
        objs = nb; objs_cap = nc; \
    } \
    objs[objs_count++] = (o); obj_retain(o); \
} while(0)

    while (pos + 4 <= len) {
        uint32_t tag = get32(buf + pos); pos += 4;
        uint32_t type = tag & kOSSerializeTypeMask;
        uint32_t dlen = tag & kOSSerializeDataMask;
        int end = (tag & kOSSerializeEndCollecton) != 0;
        SimObj *newobj = NULL;

        switch (type) {
        case kOSSerializeDictionary:
            if (sdepth >= STACK_MAX) goto fail;
            if (indexed && pos + 4 <= len) pos += 4;
            newobj = obj_alloc(OBJ_DICT, NULL, 0);
            if (!newobj) goto fail;
            stack[sdepth].type = kOSSerializeDictionary;
            stack[sdepth].remaining = dlen * 2;
            stack[sdepth].need_key = 1;
            stack[sdepth].obj = newobj;
            sdepth++;
            break;
        case kOSSerializeArray:
            if (sdepth >= STACK_MAX) goto fail;
            if (indexed && pos + 4 <= len) pos += 4;
            newobj = obj_alloc(OBJ_ARRAY, NULL, 0);
            if (!newobj) goto fail;
            stack[sdepth].type = kOSSerializeArray;
            stack[sdepth].remaining = dlen;
            stack[sdepth].need_key = 0;
            stack[sdepth].obj = newobj;
            sdepth++;
            break;
        case kOSSerializeSet:
            if (sdepth >= STACK_MAX) goto fail;
            if (indexed && pos + 4 <= len) pos += 4;
            newobj = obj_alloc(OBJ_SET, NULL, 0);
            if (!newobj) goto fail;
            stack[sdepth].type = kOSSerializeSet;
            stack[sdepth].remaining = dlen;
            stack[sdepth].need_key = 0;
            stack[sdepth].obj = newobj;
            sdepth++;
            break;
        case kOSSerializeNumber:
            if (pos + 8 > len) goto fail;
            if (dlen != 8 && dlen != 16 && dlen != 32 && dlen != 64 &&
                dlen != 31 && dlen != 63) goto fail;
            newobj = obj_alloc(OBJ_NUMBER, buf + pos, 8);
            pos += 8;
            break;
        case kOSSerializeSymbol:
            if (dlen == 0 || pos + align4(dlen) > len) goto fail;
            if (buf[pos + dlen - 1] != '\0') goto fail;
            newobj = obj_alloc(OBJ_SYMBOL, buf + pos, dlen);
            pos += align4(dlen);
            break;
        case kOSSerializeString:
            if (pos + align4(dlen) > len) goto fail;
            newobj = obj_alloc(OBJ_STRING, buf + pos, dlen);
            pos += align4(dlen);
            break;
        case kOSSerializeData:
            if (pos + align4(dlen) > len) goto fail;
            newobj = obj_alloc(OBJ_DATA, buf + pos, dlen);
            pos += align4(dlen);
            break;
        case kOSSerializeBoolean:
            newobj = obj_alloc(OBJ_BOOLEAN, NULL, 0);
            break;
        case kOSSerializeObject:
            if (dlen >= objs_count) goto fail;
            newobj = objs[dlen];
            obj_retain(newobj);
            break;
        default:
            goto fail;
        }

        if (!newobj) goto fail;
        if (type != kOSSerializeObject) { OBJS_ADD(newobj); }

        if (sdepth > 0) {
            StackEntry *top = &stack[sdepth - 1];
            if (top->type == kOSSerializeDictionary) {
                if (top->need_key) {
                    sym_pending = newobj;
                    obj_retain(sym_pending);
                } else {
                    if (sym_pending) {
                        obj_add_child(top->obj, sym_pending);
                        obj_release(sym_pending);
                        sym_pending = NULL;
                    }
                    obj_add_child(top->obj, newobj);
                }
                top->need_key = !top->need_key;
            } else {
                obj_add_child(top->obj, newobj);
            }
            if (top->remaining > 0) top->remaining--;
        } else if (!result) {
            result = newobj;
            obj_retain(result);
        }

        if (type != kOSSerializeObject) obj_release(newobj);

        if (end && sdepth > 0) {
            sdepth--;
            if (sdepth > 0) {
                obj_add_child(stack[sdepth - 1].obj, stack[sdepth].obj);
            } else if (!result) {
                result = stack[0].obj;
                obj_retain(result);
            }
        }
    }

    if (sym_pending) obj_release(sym_pending);
    for (uint32_t i = 0; i < objs_count; i++) obj_release(objs[i]);
    free(objs);
    return result;

fail:
    if (sym_pending) obj_release(sym_pending);
    for (uint32_t i = 0; i < objs_count; i++) obj_release(objs[i]);
    free(objs);
    if (result) obj_release(result);
    return NULL;
}
#undef OBJS_ADD

static void put32(uint8_t *b, uint32_t v) { memcpy(b, &v, 4); }

static const uint32_t num_lens[] = {8, 16, 32, 64, 31, 63};
static const char *iosurf_keys[] = {
    "IOSurfaceAllocSize", "IOSurfaceWidth", "IOSurfaceHeight",
    "IOSurfaceBytesPerRow", "IOSurfaceBytesPerElement",
    "IOSurfacePixelFormat", "IOSurfaceIsGlobal",
    "IOSurfacePlaneInfo", "IOSurfacePlaneWidth",
    "IOSurfacePlaneHeight", "IOSurfacePlaneBytesPerRow",
    "IOSurfacePlaneOffset", "IOSurfacePlaneSize",
};
#define IOSURF_KEYS_COUNT 13

static size_t gen_blob(uint8_t *out, size_t max_size, unsigned int *seed) {
    if (max_size < 20) return 0;
    size_t pos = 0;
    out[pos++] = rand_r(seed) % 3;
    put32(out + pos, rand_r(seed)); pos += 4;
    put32(out + pos, rand_r(seed)); pos += 4;
    put32(out + pos, rand_r(seed)); pos += 4;
    put32(out + pos, kOSSerializeBinarySignature); pos += 4;
    int dict_count = 1 + (rand_r(seed) % 3);
    put32(out + pos, kOSSerializeDictionary | dict_count); pos += 4;
    int need_key = 1, entries = 0, needed = dict_count * 2;
    while (pos + 4 <= max_size && entries < needed) {
        int is_last = (entries == needed - 1);
        uint32_t etag = 0;
        if (need_key) {
            const char *key = iosurf_keys[rand_r(seed) % IOSURF_KEYS_COUNT];
            size_t klen = strlen(key) + 1;
            if (pos + 4 + align4(klen) > max_size) break;
            etag = kOSSerializeSymbol | (uint32_t)klen;
            if (is_last) etag |= kOSSerializeEndCollecton;
            put32(out + pos, etag); pos += 4;
            memcpy(out + pos, key, klen);
            pos += align4(klen);
            need_key = 0;
        } else {
            int vt = rand_r(seed) % 4;
            if (vt == 0 && pos + 12 <= max_size) {
                etag = kOSSerializeNumber | num_lens[rand_r(seed) % 6];
                if (is_last) etag |= kOSSerializeEndCollecton;
                put32(out + pos, etag); pos += 4;
                put32(out + pos, rand_r(seed)); pos += 4;
                put32(out + pos, rand_r(seed)); pos += 4;
            } else if (vt == 1 && pos + 4 <= max_size) {
                etag = kOSSerializeBoolean | (rand_r(seed) & 1);
                if (is_last) etag |= kOSSerializeEndCollecton;
                put32(out + pos, etag); pos += 4;
            } else if (pos + 8 <= max_size) {
                int slen = 1 + (rand_r(seed) % 16);
                if (pos + 4 + align4(slen + 1) > max_size) break;
                etag = kOSSerializeString | (uint32_t)(slen + 1);
                if (is_last) etag |= kOSSerializeEndCollecton;
                put32(out + pos, etag); pos += 4;
                for (int i = 0; i < slen; i++) out[pos + i] = 'A' + (rand_r(seed) % 26);
                out[pos + slen] = '\0';
                pos += align4(slen + 1);
            }
            need_key = 1;
        }
        entries++;
    }
    return pos;
}

size_t LLVMFuzzerCustomMutator(uint8_t *data, size_t size, size_t max_size,
                                unsigned int seed) {
    if (size < 17 || (seed % 5) == 0) {
        size_t ns = gen_blob(data, max_size, &seed);
        if (ns > 0) return ns;
    }
    if (size > 17) {
        size_t off = 13 + (rand_r(&seed) % (size - 13));
        int strat = rand_r(&seed) % 6;
        switch (strat) {
        case 0: data[off] ^= (1 << (rand_r(&seed) % 8)); break;
        case 1: if (off + 4 <= size) {
            uint32_t t = get32(data + off);
            uint32_t types[] = {kOSSerializeDictionary, kOSSerializeArray, kOSSerializeNumber,
                kOSSerializeSymbol, kOSSerializeString, kOSSerializeData,
                kOSSerializeBoolean, kOSSerializeObject};
            t = (t & ~kOSSerializeTypeMask) | types[rand_r(&seed) % 8];
            put32(data + off, t);
        } break;
        case 2: if (off + 4 <= size) {
            uint32_t t = get32(data + off);
            t ^= kOSSerializeEndCollecton;
            put32(data + off, t);
        } break;
        case 3: data[0] = rand_r(&seed) % 3; break;
        case 4:
            if (size >= 5) put32(data + 1, rand_r(&seed));
            break;
        case 5:
            if (size >= 13) {
                put32(data + 5, rand_r(&seed));
                put32(data + 9, rand_r(&seed));
            }
            break;
        }
    }
    return size;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 17 || size > 65536) return 0;
    uint8_t handler = data[0] % 3;
    const uint8_t *args = data + 1;
    size_t args_len = size - 1;
    uint32_t surface_id = get32(args);
    if (args_len < 13) return 0;
    const uint8_t *blob = args + 12;
    size_t blob_len = args_len - 12;

    SimObj *parsed = parse_binary(blob, blob_len);
    if (!parsed) return 0;

    switch (handler) {
    case 0: {
        SimObj *key_obj = obj_get_element(parsed, 0);
        SimObj *val_obj = obj_get_element(parsed, 1);
        if (key_obj && val_obj) {
            const char *key_str = obj_get_cstring(key_obj);
            if (key_str) {
                if (key_obj->otype == OBJ_SYMBOL || key_obj->otype == OBJ_STRING) {
                    store_set(key_str, val_obj);
                }
                if (key_obj->otype != OBJ_SYMBOL && key_obj->otype != OBJ_STRING) {
                    volatile const char *bad = obj_get_cstring(key_obj);
                    (void)bad;
                }
            }
        }
        break;
    }
    case 1: {
        SimObj *key_obj = obj_get_element(parsed, 0);
        if (key_obj) {
            const char *key_str = obj_get_cstring(key_obj);
            if (key_str) {
                SimObj *found = store_get(key_str);
                if (found) {
                    volatile size_t len = found->dlen;
                    if (found->data && len > 0) {
                        volatile uint8_t first = found->data[0];
                        volatile uint8_t last = found->data[len - 1];
                        (void)first; (void)last;
                    }
                }
            }
        }
        break;
    }
    case 2: {
        SimObj *key_obj = obj_get_element(parsed, 0);
        if (key_obj) {
            const char *key_str = obj_get_cstring(key_obj);
            if (key_str) {
                store_remove(key_str);
            }
        }
        break;
    }
    }

    obj_release(parsed);
    if (g_store.count > 32) store_clear();
    return 0;
}
