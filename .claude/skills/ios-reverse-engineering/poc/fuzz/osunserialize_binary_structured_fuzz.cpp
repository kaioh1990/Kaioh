// Structure-aware fuzzer for OSUnserializeBinary — v7
// Uses LLVMFuzzerCustomMutator to generate valid binary serialization token streams
// that pass header validation and recurse into collections/refs/nesting.
//
// The binary format: 4-byte signature, then 32-bit key words where:
//   bits 24-30 = type, bits 0-23 = length, bit 31 = end-collection
//   Some types have trailing payload (number: 8 bytes, symbol/string/data: word-aligned)
//
// Build: /opt/homebrew/opt/llvm/bin/clang++ -g -O1 -fsanitize=fuzzer,address,undefined \
//        -std=c++17 -I. -Wno-macro-redefined -Wno-gnu-designator -DARENA_MODE \
//        -o osunserialize_binary_structured_fuzz osunserialize_binary_structured_fuzz.cpp
// Run:   ./osunserialize_binary_structured_fuzz corpus_binary_structured -fork=4 -max_len=16384 -timeout=5 -rss_limit_mb=1024

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <cstdio>
#include <new>
#include <vector>
#include <algorithm>

// ---- kernel stubs (same as v5) ----
#define KERNEL 1
#define os_add_overflow __builtin_add_overflow
#define os_mul_overflow __builtin_mul_overflow
#define IOLog(...)
#define kprintf(...)
#define panic(...) __builtin_trap()
#define bcopy(s,d,l) memcpy(d,s,l)
#define bzero(p,l) memset(p,0,l)
#define DEBG(fmt, args ...)

static std::vector<void*> g_arena;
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

#define OSDynamicCast(type, obj) dynamic_cast<type *>(obj)
#include <cassert>
#define kfree_type(type, count, ptr) ((void)(ptr))
#include "OSSerializeBinary_func_trimmed.h"

// ========== STRUCTURE-AWARE CUSTOM MUTATOR ==========

// RNG helper seeded from libFuzzer's seed
static uint32_t rng_state;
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

// Emit a 32-bit word into buffer, return bytes written
static size_t emit_u32(uint8_t *buf, size_t pos, size_t max, uint32_t val) {
    if (pos + 4 > max) return 0;
    memcpy(buf + pos, &val, 4);
    return 4;
}

// Emit raw bytes (word-aligned) into buffer
static size_t emit_bytes(uint8_t *buf, size_t pos, size_t max, const void *data, size_t len) {
    size_t aligned = (len + 3) & ~3UL;
    if (pos + aligned > max) return 0;
    memcpy(buf + pos, data, len);
    if (aligned > len) memset(buf + pos + len, 0, aligned - len);
    return aligned;
}

// Valid type tags for the binary format
static const uint32_t kTypes[] = {
    kOSSerializeDictionary, kOSSerializeArray, kOSSerializeSet,
    kOSSerializeNumber, kOSSerializeSymbol, kOSSerializeString,
    kOSSerializeData, kOSSerializeBoolean, kOSSerializeObject,
};
static const int kNumTypes = sizeof(kTypes) / sizeof(kTypes[0]);

// Valid number bit-widths
static const uint32_t kNumBits[] = { 8, 16, 32, 64, 31, 63 };

// Generate a structurally valid binary serialization from scratch
static size_t generate_valid_binary(uint8_t *buf, size_t maxSize, unsigned seed) {
    rng_state = seed ? seed : 1;
    size_t pos = 0;

    // Signature
    bool indexed = (rng_next() % 4 == 0);
    if (indexed) {
        uint8_t sig[4] = {0xD4, 0, 0, 0};
        size_t w = emit_bytes(buf, pos, maxSize, sig, 4);
        if (!w) return pos;
        pos += w;
    } else {
        uint8_t sig[4] = {0xD3, 0, 0, 0};
        size_t w = emit_bytes(buf, pos, maxSize, sig, 4);
        if (!w) return pos;
        pos += w;
    }

    uint32_t objCount = 0;
    int stackDepth = 0;
    int maxTokens = rng_range(2, 60);
    bool needsSymbol = false; // true when inside a dict expecting a key

    for (int i = 0; i < maxTokens && pos + 4 <= maxSize; i++) {
        uint32_t typeIdx;
        uint32_t type;
        uint32_t len = 0;
        uint32_t endBit = 0;

        // Decide whether to end a collection
        if (stackDepth > 0 && rng_next() % 5 == 0) {
            endBit = kOSSerializeEndCollecton;
            stackDepth--;
        }

        // If inside dict and need a symbol key, force symbol type
        if (needsSymbol) {
            type = kOSSerializeSymbol;
        } else {
            typeIdx = rng_next() % kNumTypes;
            type = kTypes[typeIdx];

            // Limit nesting depth
            if (stackDepth >= 8) {
                while (type == kOSSerializeDictionary || type == kOSSerializeArray || type == kOSSerializeSet) {
                    typeIdx = rng_next() % kNumTypes;
                    type = kTypes[typeIdx];
                }
            }

            // Object refs only valid if we have prior objects
            if (type == kOSSerializeObject && objCount == 0) {
                type = kOSSerializeBoolean;
            }
        }

        switch (type) {
        case kOSSerializeDictionary: {
            len = rng_range(1, 16);
            uint32_t key = type | len | endBit;
            size_t w = emit_u32(buf, pos, maxSize, key);
            if (!w) goto done;
            pos += w;
            if (indexed) {
                // indexed format has an extra length word
                w = emit_u32(buf, pos, maxSize, len);
                if (!w) goto done;
                pos += w;
            }
            if (len > 0) {
                stackDepth++;
                needsSymbol = true;
            }
            objCount++;
            break;
        }
        case kOSSerializeArray: {
            len = rng_range(1, 16);
            uint32_t key = type | len | endBit;
            size_t w = emit_u32(buf, pos, maxSize, key);
            if (!w) goto done;
            pos += w;
            if (indexed) {
                w = emit_u32(buf, pos, maxSize, len);
                if (!w) goto done;
                pos += w;
            }
            if (len > 0) {
                stackDepth++;
                needsSymbol = false;
            }
            objCount++;
            break;
        }
        case kOSSerializeSet: {
            len = rng_range(1, 16);
            uint32_t key = type | len | endBit;
            size_t w = emit_u32(buf, pos, maxSize, key);
            if (!w) goto done;
            pos += w;
            if (indexed) {
                w = emit_u32(buf, pos, maxSize, len);
                if (!w) goto done;
                pos += w;
            }
            if (len > 0) {
                stackDepth++;
                needsSymbol = false;
            }
            objCount++;
            break;
        }
        case kOSSerializeNumber: {
            uint32_t bits = kNumBits[rng_next() % 6];
            uint32_t key = type | bits | endBit;
            size_t w = emit_u32(buf, pos, maxSize, key);
            if (!w) goto done;
            pos += w;
            // 8 bytes of numeric value
            uint64_t val = ((uint64_t)rng_next() << 32) | rng_next();
            w = emit_bytes(buf, pos, maxSize, &val, 8);
            if (!w) goto done;
            pos += w;
            objCount++;
            needsSymbol = false;
            break;
        }
        case kOSSerializeSymbol: {
            // Generate a null-terminated symbol string
            uint32_t slen = rng_range(1, 32);
            char symBuf[64];
            for (uint32_t j = 0; j < slen - 1; j++) {
                symBuf[j] = 'a' + (rng_next() % 26);
            }
            symBuf[slen - 1] = '\0';

            uint32_t key = type | slen | endBit;
            size_t w = emit_u32(buf, pos, maxSize, key);
            if (!w) goto done;
            pos += w;
            w = emit_bytes(buf, pos, maxSize, symBuf, slen);
            if (!w) goto done;
            pos += w;
            objCount++;
            needsSymbol = false;
            break;
        }
        case kOSSerializeString: {
            uint32_t slen = rng_range(0, 64);
            char strBuf[68];
            for (uint32_t j = 0; j < slen; j++) {
                strBuf[j] = 0x20 + (rng_next() % 95);
            }
            uint32_t key = type | slen | endBit;
            size_t w = emit_u32(buf, pos, maxSize, key);
            if (!w) goto done;
            pos += w;
            if (slen > 0) {
                w = emit_bytes(buf, pos, maxSize, strBuf, slen);
                if (!w) goto done;
                pos += w;
            }
            objCount++;
            needsSymbol = false;
            break;
        }
        case kOSSerializeData: {
            uint32_t dlen = rng_range(0, 128);
            uint32_t key = type | dlen | endBit;
            size_t w = emit_u32(buf, pos, maxSize, key);
            if (!w) goto done;
            pos += w;
            if (dlen > 0) {
                // Fill with pseudo-random bytes
                uint8_t dataBuf[132];
                for (uint32_t j = 0; j < dlen; j++) dataBuf[j] = rng_next() & 0xFF;
                w = emit_bytes(buf, pos, maxSize, dataBuf, dlen);
                if (!w) goto done;
                pos += w;
            }
            objCount++;
            needsSymbol = false;
            break;
        }
        case kOSSerializeBoolean: {
            len = rng_next() & 1;
            uint32_t key = type | len | endBit;
            size_t w = emit_u32(buf, pos, maxSize, key);
            if (!w) goto done;
            pos += w;
            objCount++;
            needsSymbol = false;
            break;
        }
        case kOSSerializeObject: {
            // Reference a previously created object
            len = rng_range(0, objCount);
            uint32_t key = type | len | endBit;
            size_t w = emit_u32(buf, pos, maxSize, key);
            if (!w) goto done;
            pos += w;
            needsSymbol = false;
            break;
        }
        }
    }

done:
    return pos;
}

// Mutate an existing binary serialization while preserving structure
static size_t mutate_binary(uint8_t *data, size_t size, size_t maxSize) {
    if (size < 8) return size;

    uint32_t strategy = rng_next() % 10;

    if (strategy < 3) {
        // Flip a random bit in the token stream (after signature)
        size_t byteIdx = 4 + (rng_next() % (size - 4));
        uint8_t bitIdx = rng_next() % 8;
        data[byteIdx] ^= (1 << bitIdx);
    } else if (strategy < 5) {
        // Change a type tag in a random 32-bit word (after signature)
        size_t wordCount = (size - 4) / 4;
        if (wordCount == 0) return size;
        size_t wordIdx = rng_next() % wordCount;
        size_t bytePos = 4 + wordIdx * 4;
        uint32_t word;
        memcpy(&word, data + bytePos, 4);
        // Replace the type field with a random valid type
        uint32_t newType = kTypes[rng_next() % kNumTypes];
        word = (word & ~kOSSerializeTypeMask) | newType;
        memcpy(data + bytePos, &word, 4);
    } else if (strategy < 7) {
        // Toggle the end-collection bit on a random word
        size_t wordCount = (size - 4) / 4;
        if (wordCount == 0) return size;
        size_t wordIdx = rng_next() % wordCount;
        size_t bytePos = 4 + wordIdx * 4;
        uint32_t word;
        memcpy(&word, data + bytePos, 4);
        word ^= kOSSerializeEndCollecton;
        memcpy(data + bytePos, &word, 4);
    } else if (strategy < 8) {
        // Mutate the length field of a random word
        size_t wordCount = (size - 4) / 4;
        if (wordCount == 0) return size;
        size_t wordIdx = rng_next() % wordCount;
        size_t bytePos = 4 + wordIdx * 4;
        uint32_t word;
        memcpy(&word, data + bytePos, 4);
        uint32_t newLen = rng_next() & kOSSerializeDataMask;
        word = (word & ~kOSSerializeDataMask) | newLen;
        memcpy(data + bytePos, &word, 4);
    } else if (strategy < 9 && size + 12 <= maxSize) {
        // Insert a new token at a random word boundary
        size_t wordCount = (size - 4) / 4;
        size_t insertWord = rng_next() % (wordCount + 1);
        size_t insertPos = 4 + insertWord * 4;
        uint32_t newType = kTypes[rng_next() % kNumTypes];
        uint32_t newKey = newType | (rng_next() & 0xF);
        // Shift everything after insertPos
        memmove(data + insertPos + 4, data + insertPos, size - insertPos);
        memcpy(data + insertPos, &newKey, 4);
        size += 4;
    } else {
        // Delete a random 32-bit word (not signature)
        size_t wordCount = (size - 4) / 4;
        if (wordCount <= 1) return size;
        size_t delWord = rng_next() % wordCount;
        size_t delPos = 4 + delWord * 4;
        memmove(data + delPos, data + delPos + 4, size - delPos - 4);
        size -= 4;
    }

    return size;
}

// libFuzzer custom mutator entry point
extern "C" size_t LLVMFuzzerCustomMutator(uint8_t *data, size_t size, size_t maxSize, unsigned int seed) {
    rng_state = seed ? seed : 1;

    // 30% chance: generate a completely new structurally valid input
    if (size < 8 || (rng_next() % 10) < 3) {
        return generate_valid_binary(data, maxSize, seed);
    }

    // 70% chance: mutate the existing input (1-3 mutations)
    int numMutations = 1 + (rng_next() % 3);
    for (int i = 0; i < numMutations; i++) {
        size = mutate_binary(data, size, maxSize);
    }
    return size;
}

// Standard test entry point
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) return 0;

    // Align buffer (parser requires 4-byte alignment)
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
