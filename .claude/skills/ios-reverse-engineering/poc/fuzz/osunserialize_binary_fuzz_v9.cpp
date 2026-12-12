// Structure-aware fuzzer for OSUnserializeBinary — v9
// Improvements over v8:
// 1. Seed corpus with real IOSurface property patterns (the actual keys the kernel parses)
// 2. Targeted mutations for known vulnerability classes:
//    - Integer overflow in length fields (len near 0x00FFFFFF)
//    - Object reference to freed/invalid indices
//    - Dictionary key/value desync (odd symbol count, non-symbol keys)
//    - Stack underflow via premature end-collection bits
//    - Indexed mode length mismatch
//    - Cross-type confusion (symbol where number expected, etc.)
// 3. Stress the setAtIndex growth path (objsCapacity, stackCapacity)
//
// Build: /opt/homebrew/opt/llvm/bin/clang++ -g -O1 -fsanitize=fuzzer,address,undefined \
//        -std=c++17 -I. -Wno-macro-redefined -Wno-gnu-designator -DARENA_MODE \
//        -o osunserialize_binary_fuzz_v9 osunserialize_binary_fuzz_v9.cpp
// Run:   ./osunserialize_binary_fuzz_v9 corpus_binary_v9 -fork=4 -max_len=65536 -timeout=10 -rss_limit_mb=2048

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <cstdio>
#include <new>
#include <vector>
#include <algorithm>

// ---- kernel stubs ----
#define KERNEL 1
#define os_add_overflow __builtin_add_overflow
#define os_mul_overflow __builtin_mul_overflow
#define IOLog(...)
#define kprintf(...)
#define panic(...) __builtin_trap()
#define bcopy(s,d,l) memcpy(d,s,l)
#define bzero(p,l) memset(p,0,l)
#define DEBG(fmt, args ...)

static thread_local std::vector<void*> g_arena;
static void arena_register(void *p) { g_arena.push_back(p); }
static void arena_free_all() {
    for (auto p : g_arena) free(p);
    g_arena.clear();
}

class OSObject {
public:
    int refCount;
    OSObject() : refCount(1) {}
    virtual ~OSObject() {}
    virtual void retain() const { const_cast<OSObject*>(this)->refCount++; }
    virtual void release() { }
};

class OSString : public OSObject {
    char *s; size_t l;
public:
    OSString(const char *cs, size_t cl) : l(cl) {
        s = (char*)malloc(cl+1); arena_register(s);
        if(cs&&cl) memcpy(s,cs,cl); s[cl]=0;
    }
    ~OSString() {}
    const char *getCStringNoCopy() const { return s; }
    unsigned int getLength() const { return (unsigned int)l; }
    static OSString *withCString(const char *cs, size_t cl) {
        if (!cs) return nullptr;
        if (cl >= (1U << 24)) return nullptr;
        size_t actual = strnlen(cs, cl);
        if (actual < cl) cl = actual;
        auto *o = new OSString(cs, cl); arena_register(o); return o;
    }
    static OSString *withCString(const char *cs) {
        if (!cs) return nullptr;
        auto *o = new OSString(cs, strlen(cs)); arena_register(o); return o;
    }
    static OSString *withString(OSString *other) {
        auto *o = new OSString(other->s, other->l); arena_register(o); return o;
    }
};

class OSSymbol : public OSString {
public:
    OSSymbol(const char *cs) : OSString(cs, strlen(cs)) {}
    static OSSymbol *withCString(const char *cs) {
        auto *o = new OSSymbol(cs); arena_register(o); return o;
    }
    static OSSymbol *withString(OSString *s) {
        auto *o = new OSSymbol(s->getCStringNoCopy()); arena_register(o); return o;
    }
};

class OSData : public OSObject {
    void *d; size_t l;
public:
    OSData(const void *dd, size_t ll) : l(ll) {
        d = malloc(ll?ll:1); arena_register(d);
        if(dd&&ll) memcpy(d,dd,ll);
    }
    ~OSData() {}
    static OSData *withBytes(const void *dd, size_t ll) {
        auto *o = new OSData(dd, ll); arena_register(o); return o;
    }
};

class OSNumber : public OSObject {
    uint64_t v; unsigned b;
public:
    OSNumber(uint64_t vv, unsigned bb) : v(vv), b(bb) {}
    static OSNumber *withNumber(uint64_t vv, unsigned bb) {
        auto *o = new OSNumber(vv, bb); arena_register(o); return o;
    }
    static OSNumber *withFloat(float f) { uint32_t i; memcpy(&i,&f,4); return withNumber(i, 32); }
    static OSNumber *withDouble(double d) { uint64_t i; memcpy(&i,&d,8); return withNumber(i, 64); }
};

class OSBoolean : public OSObject {
public:
    OSBoolean() { refCount = 0x7FFFFFFF; }
    void release() override {}
    static OSBoolean trueVal, falseVal;
};
OSBoolean OSBoolean::trueVal, OSBoolean::falseVal;
#define kOSBooleanTrue  (&OSBoolean::trueVal)
#define kOSBooleanFalse (&OSBoolean::falseVal)

template<typename T> class OSSharedPtr {
    T *p;
public:
    OSSharedPtr():p(0){} OSSharedPtr(T*pp):p(pp){}
    ~OSSharedPtr(){}
    T*operator->()const{return p;} operator T*()const{return p;}
    OSSharedPtr&operator=(T*pp){p=pp;return*this;}
};

static const unsigned kStubCapMax = 256;

class OSDictionary : public OSObject {
    struct E{OSSymbol*k;OSObject*v;};
    E*e;unsigned cnt,cap;
public:
    OSDictionary(unsigned c) : e(nullptr), cnt(0), cap(c > kStubCapMax ? kStubCapMax : (c ? c : 1)) {
        e = (E*)calloc(cap, sizeof(E)); arena_register(e);
    }
    ~OSDictionary(){}
    static OSDictionary*withCapacity(unsigned c){
        auto *o = new OSDictionary(c); arena_register(o); return o;
    }
    bool setObject(const OSSymbol*k,OSObject*v){
        if(cnt>=cap){
            unsigned nc=cap?cap*2:4;
            if(nc>kStubCapMax) return false;
            E* ne = (E*)calloc(nc, sizeof(E)); arena_register(ne);
            memcpy(ne, e, cap*sizeof(E));
            e=ne; cap=nc;
        }
        e[cnt].k=(OSSymbol*)k; e[cnt].v=v; cnt++; return true;
    }
};

class OSArray : public OSObject {
    OSObject**o;unsigned cnt,cap;
public:
    OSArray(unsigned c) : o(nullptr), cnt(0), cap(c > kStubCapMax ? kStubCapMax : (c ? c : 1)) {
        o = (OSObject**)calloc(cap, sizeof(OSObject*)); arena_register(o);
    }
    ~OSArray(){}
    static OSArray*withCapacity(unsigned c){
        auto *o = new OSArray(c); arena_register(o); return o;
    }
    bool setObject(OSObject*obj){
        if(cnt>=cap){
            unsigned nc=cap?cap*2:4;
            if(nc>kStubCapMax) return false;
            OSObject** no_ = (OSObject**)calloc(nc, sizeof(OSObject*)); arena_register(no_);
            memcpy(no_, o, cap*sizeof(OSObject*));
            o=no_; cap=nc;
        }
        o[cnt++]=obj; return true;
    }
};

class OSSet : public OSObject {
    OSObject**o;unsigned cnt,cap;
public:
    OSSet(unsigned c) : o(nullptr), cnt(0), cap(c > kStubCapMax ? kStubCapMax : (c ? c : 1)) {
        o = (OSObject**)calloc(cap, sizeof(OSObject*)); arena_register(o);
    }
    ~OSSet(){}
    static OSSet*withCapacity(unsigned c){
        auto *o = new OSSet(c); arena_register(o); return o;
    }
    bool setObject(OSObject*obj){
        if(cnt>=cap){
            unsigned nc=cap?cap*2:4;
            if(nc>kStubCapMax) return false;
            OSObject** no_ = (OSObject**)calloc(nc, sizeof(OSObject*)); arena_register(no_);
            memcpy(no_, o, cap*sizeof(OSObject*));
            o=no_; cap=nc;
        }
        o[cnt++]=obj; return true;
    }
};

enum {
    kOSSerializeDictionary   = 0x01000000U,
    kOSSerializeArray        = 0x02000000U,
    kOSSerializeSet          = 0x03000000U,
    kOSSerializeNumber       = 0x04000000U,
    kOSSerializeSymbol       = 0x08000000U,
    kOSSerializeString       = 0x09000000U,
    kOSSerializeData         = 0x0a000000U,
    kOSSerializeBoolean      = 0x0b000000U,
    kOSSerializeObject       = 0x0c000000U,
    kOSSerializeTypeMask     = 0x7F000000U,
    kOSSerializeDataMask     = 0x00FFFFFFU,
    kOSSerializeEndCollecton = 0x80000000U,
};
#define kOSSerializeBinarySignature        "\323\0\0"
#define kOSSerializeIndexedBinarySignature 0x000000D4

#define setAtIndex(A, IDX, O) \
    if (IDX >= A ## Capacity) { \
        uint32_t _newCap = A ## Capacity + 64; \
        if (_newCap > A ## CapacityMax) { ok = false; break; } \
        decltype(A ## Array) _newA = (decltype(A ## Array)) calloc(_newCap, sizeof(A ## Array[0])); \
        if (!_newA) { ok = false; break; } \
        memcpy(_newA, A ## Array, A ## Capacity * sizeof(A ## Array[0])); \
        arena_register(_newA); \
        A ## Array = _newA; \
        A ## Capacity = _newCap; \
    } \
    A ## Array[IDX] = O;

#define OSDynamicCast(type, obj) dynamic_cast<type *>(static_cast<OSObject *>(obj))
#include <cassert>
#define kfree_type(type, count, ptr) ((void)(ptr))
#include "OSSerializeBinary_func_trimmed.h"

// ========== RNG ==========
static thread_local uint32_t rng_state;
static uint32_t rng_next() {
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 17;
    rng_state ^= rng_state << 5;
    return rng_state;
}
static uint32_t rng_range(uint32_t lo, uint32_t hi) {
    if (lo >= hi) return lo;
    return lo + (rng_next() % (hi - lo));
}

static size_t emit_u32(uint8_t *buf, size_t pos, size_t max, uint32_t val) {
    if (pos + 4 > max) return 0;
    memcpy(buf + pos, &val, 4);
    return 4;
}

static size_t emit_bytes(uint8_t *buf, size_t pos, size_t max, const void *data, size_t len) {
    size_t aligned = (len + 3) & ~3UL;
    if (pos + aligned > max) return 0;
    memcpy(buf + pos, data, len);
    if (aligned > len) memset(buf + pos + len, 0, aligned - len);
    return aligned;
}

static const uint32_t kTypes[] = {
    kOSSerializeDictionary, kOSSerializeArray, kOSSerializeSet,
    kOSSerializeNumber, kOSSerializeSymbol, kOSSerializeString,
    kOSSerializeData, kOSSerializeBoolean, kOSSerializeObject,
};
static const int kNumTypes = sizeof(kTypes) / sizeof(kTypes[0]);
static const uint32_t kNumBits[] = { 8, 16, 32, 64, 31, 63 };

// ========== IOSurface property key names (what the real kernel parses) ==========
static const char *kIOSurfaceKeys[] = {
    "IOSurfaceWidth", "IOSurfaceHeight", "IOSurfaceBytesPerRow",
    "IOSurfacePixelFormat", "IOSurfaceAllocSize", "IOSurfaceBytesPerElement",
    "IOSurfaceElementWidth", "IOSurfaceElementHeight", "IOSurfaceOffset",
    "IOSurfacePlaneInfo", "IOSurfacePlaneWidth", "IOSurfacePlaneHeight",
    "IOSurfacePlaneBytesPerRow", "IOSurfacePlaneOffset", "IOSurfacePlaneSize",
    "IOSurfacePlaneBase", "IOSurfacePlaneBytesPerElement",
    "IOSurfacePlaneElementWidth", "IOSurfacePlaneElementHeight",
    "IOSurfaceCacheMode", "IOSurfaceIsGlobal", "IOSurfaceAddress",
    "IOSurfaceSeed", "IOSurfaceComponentRange",
};
static const int kNumIOSurfaceKeys = sizeof(kIOSurfaceKeys) / sizeof(kIOSurfaceKeys[0]);

// ========== VULNERABILITY-TARGETED GENERATORS ==========

// Emit a symbol (key) token
static size_t emit_symbol(uint8_t *buf, size_t pos, size_t max, const char *str, uint32_t endBit) {
    uint32_t slen = (uint32_t)strlen(str) + 1; // include NUL
    size_t w = emit_u32(buf, pos, max, kOSSerializeSymbol | slen | endBit);
    if (!w) return 0;
    pos += w;
    w = emit_bytes(buf, pos, max, str, slen);
    if (!w) return 0;
    return 4 + ((slen + 3) & ~3U);
}

// Emit a number token
static size_t emit_number(uint8_t *buf, size_t pos, size_t max, uint64_t val, uint32_t bits, uint32_t endBit) {
    size_t w = emit_u32(buf, pos, max, kOSSerializeNumber | bits | endBit);
    if (!w) return 0;
    pos += w;
    w = emit_bytes(buf, pos, max, &val, 8);
    if (!w) return 0;
    return 12;
}

// Generate a realistic IOSurface property dictionary
static size_t gen_iosurface_props(uint8_t *buf, size_t maxSize, unsigned seed) {
    rng_state = seed ? seed : 1;
    size_t pos = 0;

    bool indexed = (rng_next() % 3 == 0);
    uint8_t sig[4] = { indexed ? (uint8_t)0xD4 : (uint8_t)0xD3, 0, 0, 0 };
    size_t w = emit_bytes(buf, pos, maxSize, sig, 4);
    if (!w) return 0;
    pos += w;

    // Top-level dict
    uint32_t numKeys = rng_range(2, 12);
    w = emit_u32(buf, pos, maxSize, kOSSerializeDictionary | numKeys);
    if (!w) return pos;
    pos += w;
    if (indexed) {
        w = emit_u32(buf, pos, maxSize, numKeys);
        if (!w) return pos;
        pos += w;
    }

    for (uint32_t k = 0; k < numKeys && pos + 20 <= maxSize; k++) {
        uint32_t endBit = (k == numKeys - 1) ? kOSSerializeEndCollecton : 0;

        // Pick a real IOSurface key name
        const char *keyName = kIOSurfaceKeys[rng_next() % kNumIOSurfaceKeys];
        w = emit_symbol(buf, pos, maxSize, keyName, 0);
        if (!w) break;
        pos += w;

        // Value: usually a number, sometimes nested (PlaneInfo is an array of dicts)
        if (strcmp(keyName, "IOSurfacePlaneInfo") == 0 && rng_next() % 2 == 0) {
            // Nested: array of plane dicts
            uint32_t numPlanes = rng_range(1, 4);
            w = emit_u32(buf, pos, maxSize, kOSSerializeArray | numPlanes | endBit);
            if (!w) break;
            pos += w;
            if (indexed) { w = emit_u32(buf, pos, maxSize, numPlanes); if (!w) break; pos += w; }

            for (uint32_t p = 0; p < numPlanes && pos + 40 <= maxSize; p++) {
                uint32_t planeEndBit = (p == numPlanes - 1) ? kOSSerializeEndCollecton : 0;
                uint32_t planeKeys = rng_range(2, 5);
                w = emit_u32(buf, pos, maxSize, kOSSerializeDictionary | planeKeys | planeEndBit);
                if (!w) goto done;
                pos += w;
                if (indexed) { w = emit_u32(buf, pos, maxSize, planeKeys); if (!w) goto done; pos += w; }

                for (uint32_t pk = 0; pk < planeKeys && pos + 20 <= maxSize; pk++) {
                    uint32_t pkEnd = (pk == planeKeys - 1) ? kOSSerializeEndCollecton : 0;
                    static const char *planeKeyNames[] = {
                        "IOSurfacePlaneWidth", "IOSurfacePlaneHeight",
                        "IOSurfacePlaneBytesPerRow", "IOSurfacePlaneOffset",
                        "IOSurfacePlaneSize", "IOSurfacePlaneBytesPerElement"
                    };
                    w = emit_symbol(buf, pos, maxSize, planeKeyNames[rng_next() % 6], 0);
                    if (!w) goto done;
                    pos += w;
                    // Fuzz the value: sometimes valid, sometimes edge-case
                    uint64_t val;
                    uint32_t bits = 32;
                    switch (rng_next() % 5) {
                    case 0: val = 0; break;
                    case 1: val = 0xFFFFFFFF; break;
                    case 2: val = 0x7FFFFFFF; break;
                    case 3: val = rng_range(1, 4096); break;
                    default: val = ((uint64_t)rng_next() << 32) | rng_next(); bits = 64; break;
                    }
                    w = emit_number(buf, pos, maxSize, val, bits, pkEnd);
                    if (!w) goto done;
                    pos += w;
                }
            }
        } else {
            // Simple number value with edge cases
            uint64_t val;
            uint32_t bits;
            switch (rng_next() % 8) {
            case 0: val = 0; bits = 32; break;
            case 1: val = 0xFFFFFFFF; bits = 32; break;
            case 2: val = 0x7FFFFFFF; bits = 32; break;
            case 3: val = 1; bits = 32; break;
            case 4: val = (uint64_t)0xFFFFFFFFFFFFFFFFULL; bits = 64; break;
            case 5: val = rng_range(1, 65536); bits = 32; break;
            case 6: { float f = 0.0f; memcpy(&val, &f, 4); val &= 0xFFFFFFFF; bits = 31; break; }
            default: val = rng_next(); bits = kNumBits[rng_next() % 6]; break;
            }
            w = emit_number(buf, pos, maxSize, val, bits, endBit);
            if (!w) break;
            pos += w;
        }
    }
done:
    return pos;
}

// ========== TARGETED VULNERABILITY PATTERNS ==========

// Pattern 1: Length overflow — set length field near max (0x00FFFFFF)
static size_t gen_length_overflow(uint8_t *buf, size_t maxSize, unsigned seed) {
    rng_state = seed ? seed : 1;
    size_t pos = 0;
    uint8_t sig[4] = {0xD3, 0, 0, 0};
    pos += emit_bytes(buf, pos, maxSize, sig, 4);

    // Dict with one key-value
    pos += emit_u32(buf, pos, maxSize, kOSSerializeDictionary | 1);
    pos += emit_symbol(buf, pos, maxSize, "key", 0);

    // The attack: a data/string/symbol with length near 0x00FFFFFF
    uint32_t type = kTypes[3 + (rng_next() % 4)]; // number, symbol, string, data
    uint32_t badLen;
    switch (rng_next() % 6) {
    case 0: badLen = 0x00FFFFFF; break;
    case 1: badLen = 0x00FFFFFE; break;
    case 2: badLen = 0x00800000; break;
    case 3: badLen = 0x00FFFFFF - (rng_next() % 16); break;
    case 4: badLen = 0; break; // zero-length symbol/string
    default: badLen = rng_range(0x00FF0000, 0x00FFFFFF); break;
    }

    pos += emit_u32(buf, pos, maxSize, type | badLen | kOSSerializeEndCollecton);

    // Add a few bytes of payload so the parser reads into it
    if (type == kOSSerializeNumber) {
        uint64_t v = 0x4141414141414141ULL;
        pos += emit_bytes(buf, pos, maxSize, &v, 8);
    } else {
        // Don't actually provide badLen bytes — the parser should bounds-check
        uint8_t small[64];
        memset(small, 'A', sizeof(small));
        if (badLen == 0 && type == kOSSerializeSymbol) small[0] = '\0';
        size_t provide = std::min((size_t)64, maxSize - pos);
        if (provide > 0) {
            small[provide - 1] = '\0';
            pos += emit_bytes(buf, pos, maxSize, small, provide);
        }
    }
    return pos;
}

// Pattern 2: Object reference to invalid/future index
static size_t gen_bad_objref(uint8_t *buf, size_t maxSize, unsigned seed) {
    rng_state = seed ? seed : 1;
    size_t pos = 0;
    uint8_t sig[4] = {0xD3, 0, 0, 0};
    pos += emit_bytes(buf, pos, maxSize, sig, 4);

    // Array with 3 elements
    pos += emit_u32(buf, pos, maxSize, kOSSerializeArray | 3);
    // Element 0: a boolean (objsIdx = 1 after this)
    pos += emit_u32(buf, pos, maxSize, kOSSerializeBoolean | 1);
    // Element 1: object ref to various bad indices
    uint32_t badRef;
    switch (rng_next() % 5) {
    case 0: badRef = 255; break;    // way past objsIdx
    case 1: badRef = 1; break;      // == objsIdx (off by one)
    case 2: badRef = 0x00FFFFFF; break; // max possible ref
    case 3: badRef = 0; break;      // self-ref to the array itself
    default: badRef = rng_range(2, 100); break;
    }
    pos += emit_u32(buf, pos, maxSize, kOSSerializeObject | badRef);
    // Element 2: end collection
    pos += emit_u32(buf, pos, maxSize, kOSSerializeBoolean | 0 | kOSSerializeEndCollecton);
    return pos;
}

// Pattern 3: Stack underflow — end-collection without matching open
static size_t gen_stack_underflow(uint8_t *buf, size_t maxSize, unsigned seed) {
    rng_state = seed ? seed : 1;
    size_t pos = 0;
    uint8_t sig[4] = {0xD3, 0, 0, 0};
    pos += emit_bytes(buf, pos, maxSize, sig, 4);

    // Open a dict
    pos += emit_u32(buf, pos, maxSize, kOSSerializeDictionary | 2);
    pos += emit_symbol(buf, pos, maxSize, "k1", 0);
    // End the collection immediately (before providing value)
    pos += emit_u32(buf, pos, maxSize, kOSSerializeBoolean | 1 | kOSSerializeEndCollecton);
    // Now we're "outside" the dict — extra end-collection
    pos += emit_u32(buf, pos, maxSize, kOSSerializeBoolean | 0 | kOSSerializeEndCollecton);
    // And another — stack should be empty, what happens?
    pos += emit_u32(buf, pos, maxSize, kOSSerializeNumber | 32 | kOSSerializeEndCollecton);
    uint64_t v = 42;
    pos += emit_bytes(buf, pos, maxSize, &v, 8);
    return pos;
}

// Pattern 4: Dict key-value desync — symbol followed by another symbol (no value)
static size_t gen_dict_desync(uint8_t *buf, size_t maxSize, unsigned seed) {
    rng_state = seed ? seed : 1;
    size_t pos = 0;
    uint8_t sig[4] = {0xD3, 0, 0, 0};
    pos += emit_bytes(buf, pos, maxSize, sig, 4);

    pos += emit_u32(buf, pos, maxSize, kOSSerializeDictionary | 4);
    // Key 1
    pos += emit_symbol(buf, pos, maxSize, "key1", 0);
    // "Value" is another symbol (not a typical value type) — the parser stores it as sym
    // then the next token replaces sym without storing a value
    pos += emit_symbol(buf, pos, maxSize, "key2", 0);
    // This becomes the "value" for key2 as far as the parser sees it
    pos += emit_symbol(buf, pos, maxSize, "key3", 0);
    // Now we end — odd number of tokens in dict
    pos += emit_u32(buf, pos, maxSize, kOSSerializeBoolean | 1 | kOSSerializeEndCollecton);
    return pos;
}

// Pattern 5: Indexed mode with wrong length words
static size_t gen_indexed_mismatch(uint8_t *buf, size_t maxSize, unsigned seed) {
    rng_state = seed ? seed : 1;
    size_t pos = 0;
    uint8_t sig[4] = {0xD4, 0, 0, 0}; // indexed mode
    pos += emit_bytes(buf, pos, maxSize, sig, 4);

    uint32_t declaredLen = rng_range(1, 8);
    pos += emit_u32(buf, pos, maxSize, kOSSerializeDictionary | declaredLen);
    // The indexed length word — make it disagree with declared len
    uint32_t indexedLen;
    switch (rng_next() % 4) {
    case 0: indexedLen = 0; break;
    case 1: indexedLen = 0xFFFFFFFF; break;
    case 2: indexedLen = declaredLen * 2; break;
    default: indexedLen = rng_range(0, 0xFFFF); break;
    }
    pos += emit_u32(buf, pos, maxSize, indexedLen);

    // Provide some key-value pairs
    for (uint32_t i = 0; i < 3 && pos + 20 <= maxSize; i++) {
        uint32_t endBit = (i == 2) ? kOSSerializeEndCollecton : 0;
        pos += emit_symbol(buf, pos, maxSize, "k", 0);
        pos += emit_number(buf, pos, maxSize, i, 32, endBit);
    }
    return pos;
}

// Pattern 6: Deep nesting to stress stack growth past stackCapacityMax (64)
static size_t gen_deep_nesting(uint8_t *buf, size_t maxSize, unsigned seed) {
    rng_state = seed ? seed : 1;
    size_t pos = 0;
    bool indexed = (rng_next() % 2 == 0);
    uint8_t sig[4] = { indexed ? (uint8_t)0xD4 : (uint8_t)0xD3, 0, 0, 0 };
    pos += emit_bytes(buf, pos, maxSize, sig, 4);

    // Nest collections 70 deep (past stackCapacityMax=64)
    uint32_t depth = rng_range(60, 80);
    for (uint32_t d = 0; d < depth && pos + 12 <= maxSize; d++) {
        uint32_t collType;
        switch (rng_next() % 3) {
        case 0: collType = kOSSerializeDictionary; break;
        case 1: collType = kOSSerializeArray; break;
        default: collType = kOSSerializeSet; break;
        }
        pos += emit_u32(buf, pos, maxSize, collType | 1);
        if (indexed) {
            pos += emit_u32(buf, pos, maxSize, 1);
        }
        // For dicts, emit a key
        if (collType == kOSSerializeDictionary) {
            pos += emit_symbol(buf, pos, maxSize, "d", 0);
        }
    }
    // Innermost value
    pos += emit_u32(buf, pos, maxSize, kOSSerializeBoolean | 1);
    // Close all with end-collection bits
    for (uint32_t d = 0; d < depth && pos + 4 <= maxSize; d++) {
        pos += emit_u32(buf, pos, maxSize, kOSSerializeBoolean | 0 | kOSSerializeEndCollecton);
    }
    return pos;
}

// Pattern 7: Many objects to stress objsCapacity growth past objsCapacityMax (256)
static size_t gen_many_objects(uint8_t *buf, size_t maxSize, unsigned seed) {
    rng_state = seed ? seed : 1;
    size_t pos = 0;
    uint8_t sig[4] = {0xD3, 0, 0, 0};
    pos += emit_bytes(buf, pos, maxSize, sig, 4);

    // Big array
    uint32_t count = rng_range(250, 300);
    pos += emit_u32(buf, pos, maxSize, kOSSerializeArray | count);

    for (uint32_t i = 0; i < count && pos + 12 <= maxSize; i++) {
        uint32_t endBit = (i == count - 1) ? kOSSerializeEndCollecton : 0;
        // Mix of types: booleans (cheap), numbers, strings, refs to earlier
        switch (rng_next() % 4) {
        case 0:
            pos += emit_u32(buf, pos, maxSize, kOSSerializeBoolean | (rng_next() & 1) | endBit);
            break;
        case 1:
            pos += emit_number(buf, pos, maxSize, rng_next(), 32, endBit);
            break;
        case 2: {
            // Short string
            char s[8] = "abcd";
            s[0] = 'a' + (i % 26);
            uint32_t slen = 5;
            pos += emit_u32(buf, pos, maxSize, kOSSerializeString | slen | endBit);
            pos += emit_bytes(buf, pos, maxSize, s, slen);
            break;
        }
        default:
            if (i > 0) {
                uint32_t ref = rng_range(0, i);
                pos += emit_u32(buf, pos, maxSize, kOSSerializeObject | ref | endBit);
            } else {
                pos += emit_u32(buf, pos, maxSize, kOSSerializeBoolean | 1 | endBit);
            }
            break;
        }
    }
    return pos;
}

// ========== CUSTOM MUTATOR ==========

typedef size_t (*GenFunc)(uint8_t *, size_t, unsigned);
static const GenFunc kGenerators[] = {
    gen_iosurface_props,
    gen_length_overflow,
    gen_bad_objref,
    gen_stack_underflow,
    gen_dict_desync,
    gen_indexed_mismatch,
    gen_deep_nesting,
    gen_many_objects,
};
static const int kNumGenerators = sizeof(kGenerators) / sizeof(kGenerators[0]);

static size_t mutate_binary(uint8_t *data, size_t size, size_t maxSize) {
    if (size < 8) return size;

    uint32_t strategy = rng_next() % 12;

    if (strategy < 2) {
        // Flip random bits
        int flips = 1 + (rng_next() % 4);
        for (int f = 0; f < flips; f++) {
            size_t byteIdx = 4 + (rng_next() % (size - 4));
            data[byteIdx] ^= (1 << (rng_next() % 8));
        }
    } else if (strategy < 4) {
        // Swap type tag
        size_t wordCount = (size - 4) / 4;
        if (wordCount == 0) return size;
        size_t wordIdx = rng_next() % wordCount;
        size_t bytePos = 4 + wordIdx * 4;
        uint32_t word;
        memcpy(&word, data + bytePos, 4);
        word = (word & ~kOSSerializeTypeMask) | kTypes[rng_next() % kNumTypes];
        memcpy(data + bytePos, &word, 4);
    } else if (strategy < 5) {
        // Toggle end-collection
        size_t wordCount = (size - 4) / 4;
        if (wordCount == 0) return size;
        size_t wordIdx = rng_next() % wordCount;
        size_t bytePos = 4 + wordIdx * 4;
        uint32_t word;
        memcpy(&word, data + bytePos, 4);
        word ^= kOSSerializeEndCollecton;
        memcpy(data + bytePos, &word, 4);
    } else if (strategy < 7) {
        // Set length to interesting value
        size_t wordCount = (size - 4) / 4;
        if (wordCount == 0) return size;
        size_t wordIdx = rng_next() % wordCount;
        size_t bytePos = 4 + wordIdx * 4;
        uint32_t word;
        memcpy(&word, data + bytePos, 4);
        uint32_t interestingLens[] = {0, 1, 0xFF, 0xFFFF, 0xFFFFFF, 0x800000, 0x7FFFFF, 63, 64, 65, 255, 256};
        uint32_t newLen = interestingLens[rng_next() % 12];
        word = (word & ~kOSSerializeDataMask) | newLen;
        memcpy(data + bytePos, &word, 4);
    } else if (strategy < 8 && size + 12 <= maxSize) {
        // Insert token
        size_t wordCount = (size - 4) / 4;
        size_t insertPos = 4 + (rng_next() % (wordCount + 1)) * 4;
        uint32_t newKey = kTypes[rng_next() % kNumTypes] | (rng_next() & 0xFF);
        if (rng_next() % 3 == 0) newKey |= kOSSerializeEndCollecton;
        memmove(data + insertPos + 4, data + insertPos, size - insertPos);
        memcpy(data + insertPos, &newKey, 4);
        size += 4;
    } else if (strategy < 9) {
        // Delete token
        size_t wordCount = (size - 4) / 4;
        if (wordCount <= 1) return size;
        size_t delPos = 4 + (rng_next() % wordCount) * 4;
        memmove(data + delPos, data + delPos + 4, size - delPos - 4);
        size -= 4;
    } else if (strategy < 10) {
        // Swap two 32-bit words
        size_t wordCount = (size - 4) / 4;
        if (wordCount < 2) return size;
        size_t a = 4 + (rng_next() % wordCount) * 4;
        size_t b = 4 + (rng_next() % wordCount) * 4;
        if (a != b) {
            uint32_t wa, wb;
            memcpy(&wa, data + a, 4);
            memcpy(&wb, data + b, 4);
            memcpy(data + a, &wb, 4);
            memcpy(data + b, &wa, 4);
        }
    } else if (strategy < 11) {
        // Toggle indexed/non-indexed signature
        data[0] = (data[0] == 0xD3) ? 0xD4 : 0xD3;
    } else {
        // Duplicate a chunk (use temp buffer to avoid overlap)
        size_t wordCount = (size - 4) / 4;
        if (wordCount < 2) return size;
        size_t srcOff = 4 + (rng_next() % wordCount) * 4;
        size_t copyLen = std::min((size_t)((rng_next() % 4 + 1) * 4), size - srcOff);
        if (size + copyLen <= maxSize) {
            uint8_t tmp[16];
            memcpy(tmp, data + srcOff, copyLen);
            size_t dstOff = 4 + (rng_next() % (wordCount + 1)) * 4;
            memmove(data + dstOff + copyLen, data + dstOff, size - dstOff);
            memcpy(data + dstOff, tmp, copyLen);
            size += copyLen;
        }
    }
    return size;
}

extern "C" size_t LLVMFuzzerCustomMutator(uint8_t *data, size_t size, size_t maxSize, unsigned int seed) {
    rng_state = seed ? seed : 1;

    // 40% chance: generate from a targeted pattern
    if (size < 8 || (rng_next() % 10) < 4) {
        GenFunc gen = kGenerators[rng_next() % kNumGenerators];
        return gen(data, maxSize, seed);
    }

    // 60% chance: mutate existing (1-3 mutations)
    int n = 1 + (rng_next() % 3);
    for (int i = 0; i < n; i++) {
        size = mutate_binary(data, size, maxSize);
    }
    return size;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) return 0;

    size_t aligned = (size + 3) & ~3UL;
    char *buf = (char *)calloc(1, aligned);
    if (!buf) return 0;
    memcpy(buf, data, size);

    OSString *err = nullptr;
    OSObject *result = OSUnserializeBinary(buf, size, &err);
    (void)result;
    (void)err;
    free(buf);
    arena_free_all();
    return 0;
}
