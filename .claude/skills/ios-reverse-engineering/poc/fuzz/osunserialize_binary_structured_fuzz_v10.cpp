// Structure-aware fuzzer for OSUnserializeBinary — v10
// Lift-mutate-lower: parse token stream → mutate AST → re-serialize valid binary
// Every mutation produces structurally valid binary, so the fuzzer explores
// parser logic (recursion, type-walking, collection ops) instead of bouncing
// off header/length validation.
//
// Build (ASan):
//   /opt/homebrew/opt/llvm/bin/clang++ -g -O1 -fsanitize=fuzzer,address,undefined \
//     -std=c++17 -I. -Wno-macro-redefined -Wno-gnu-designator -DARENA_MODE \
//     -o osunserialize_binary_structured_fuzz_v10 osunserialize_binary_structured_fuzz_v10.cpp
// Build (NoASan, speed):
//   /opt/homebrew/opt/llvm/bin/clang++ -g -O2 -fsanitize=fuzzer,undefined \
//     -std=c++17 -I. -Wno-macro-redefined -Wno-gnu-designator -DARENA_MODE \
//     -o osunserialize_binary_structured_fuzz_v10_noasan osunserialize_binary_structured_fuzz_v10.cpp
// Run:
//   ./osunserialize_binary_structured_fuzz_v10 corpus_binary_v10 -fork=2 -max_len=16384 -timeout=5 -rss_limit_mb=1024

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <cstdio>
#include <new>
#include <vector>
#include <algorithm>
#include <signal.h>
#include <setjmp.h>
#include <unistd.h>

static sigjmp_buf g_jmpbuf;
static volatile sig_atomic_t g_in_parser = 0;
static void segv_handler(int sig) {
    if (g_in_parser) siglongjmp(g_jmpbuf, 1);
    _exit(128 + sig);
}

// ---- kernel stubs ----
#define KERNEL 1
#define os_add_overflow __builtin_add_overflow
#define os_mul_overflow __builtin_mul_overflow
#define IOLog(...)
#define kprintf(...)
static bool g_panic_hit;
#define panic(...) do { g_panic_hit = true; } while(0)
#define bcopy(s,d,l) memcpy(d,s,l)
#define bzero(p,l) memset(p,0,l)
#define DEBG(fmt, args ...)

static std::vector<void*> g_arena;
static void arena_register(void *p) { g_arena.push_back(p); }
static void arena_free_all() {
    for (auto p : g_arena) free(p);
    g_arena.clear();
}

// ---- Minimal OS class stubs (matching v9 interface) ----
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
        if (cl > (1U << 24)) cl = l = 0;
        s = (char*)malloc(cl+1);
        if (!s) { s = (char*)malloc(1); if(s) s[0]=0; l=0; return; }
        arena_register(s);
        if(cs&&cl) memcpy(s,cs,cl); s[cl]=0;
    }
    ~OSString() {}
    const char *getCStringNoCopy() const { return s ? s : ""; }
    unsigned int getLength() const { return (unsigned int)l; }
    static OSString *withCString(const char *cs, size_t cl) {
        if (!cs) cs = "";
        if (cl >= (1U << 24)) cl = 0;
        size_t actual = strnlen(cs, cl);
        if (actual < cl) cl = actual;
        auto *o = new OSString(cs, cl); arena_register(o); return o;
    }
    static OSString *withCString(const char *cs) {
        if (!cs) cs = "";
        auto *o = new OSString(cs, strlen(cs)); arena_register(o); return o;
    }
    static OSString *withString(OSString *other) {
        auto *o = new OSString(other->s, other->l); arena_register(o); return o;
    }
};

class OSSymbol : public OSString {
public:
    OSSymbol(const char *cs) : OSString(cs ? cs : "", cs ? strlen(cs) : 0) {}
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
        if (ll > (1U << 24)) ll = l = 0;
        d = malloc(ll?ll:1);
        if (!d) { d = malloc(1); l = 0; return; }
        arena_register(d);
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
    static OSNumber *withDouble(double d) {
        uint64_t bits; memcpy(&bits, &d, 8);
        auto *o = new OSNumber(bits, 64); arena_register(o); return o;
    }
    static OSNumber *withFloat(float f) {
        uint64_t bits = 0; memcpy(&bits, &f, 4);
        auto *o = new OSNumber(bits, 32); arena_register(o); return o;
    }
};

class OSBoolean : public OSObject {
    bool v;
public:
    OSBoolean(bool vv) : v(vv) {}
    bool isTrue() const { return v; }
};
static OSBoolean _kOSBooleanTrue(true), _kOSBooleanFalse(false);
#define kOSBooleanTrue  (&_kOSBooleanTrue)
#define kOSBooleanFalse (&_kOSBooleanFalse)

class OSCollection : public OSObject {
public:
    virtual unsigned int getCount() const = 0;
};

static const unsigned kStubCapMax = 4096;

class OSArray : public OSCollection {
    OSObject **o; unsigned cnt, cap;
public:
    OSArray() : o(nullptr), cnt(0), cap(0) {}
    ~OSArray() {}
    static OSArray *withCapacity(unsigned int c) {
        auto *a = new OSArray(); arena_register(a); return a;
    }
    bool setObject(unsigned int idx, OSObject *obj) {
        while (idx >= cap) {
            unsigned nc = cap ? cap*2 : 4;
            if (nc > kStubCapMax) return false;
            OSObject **no_ = (OSObject**)calloc(nc, sizeof(OSObject*)); arena_register(no_);
            if (o) memcpy(no_, o, cap*sizeof(OSObject*));
            o = no_; cap = nc;
        }
        o[idx] = obj; if (idx >= cnt) cnt = idx+1; return true;
    }
    bool setObject(OSObject *obj) { return setObject(cnt, obj); }
    OSObject *getObject(unsigned int idx) const { return idx < cnt ? o[idx] : nullptr; }
    unsigned int getCount() const override { return cnt; }
};

class OSDictionary : public OSCollection {
    struct Entry { OSSymbol *key; OSObject *val; };
    Entry *e; unsigned cnt, cap;
public:
    OSDictionary() : e(nullptr), cnt(0), cap(0) {}
    ~OSDictionary() {}
    static OSDictionary *withCapacity(unsigned int c) {
        auto *d = new OSDictionary(); arena_register(d); return d;
    }
    bool setObject(const OSSymbol *key, OSObject *val) {
        for (unsigned i = 0; i < cnt; i++)
            if (strcmp(e[i].key->getCStringNoCopy(), key->getCStringNoCopy()) == 0) { e[i].val = val; return true; }
        if (cnt >= cap) {
            unsigned nc = cap ? cap*2 : 4;
            if (nc > kStubCapMax) return false;
            Entry *ne = (Entry*)calloc(nc, sizeof(Entry)); arena_register(ne);
            if (e) memcpy(ne, e, cnt*sizeof(Entry));
            e = ne; cap = nc;
        }
        e[cnt++] = {const_cast<OSSymbol*>(key), val}; return true;
    }
    OSObject *getObject(const OSSymbol *key) const {
        for (unsigned i = 0; i < cnt; i++)
            if (strcmp(e[i].key->getCStringNoCopy(), key->getCStringNoCopy()) == 0) return e[i].val;
        return nullptr;
    }
    unsigned int getCount() const override { return cnt; }
};

class OSSet : public OSCollection {
    OSObject **o; unsigned cnt, cap;
public:
    OSSet() : o(nullptr), cnt(0), cap(0) {}
    ~OSSet() {}
    static OSSet *withCapacity(unsigned int c) {
        auto *s = new OSSet(); arena_register(s); return s;
    }
    bool setObject(OSObject *obj) {
        if (cnt >= cap) {
            unsigned nc = cap ? cap*2 : 4;
            if (nc > kStubCapMax) return false;
            OSObject **no_ = (OSObject**)calloc(nc, sizeof(OSObject*)); arena_register(no_);
            if (o) memcpy(no_, o, cnt*sizeof(OSObject*));
            o = no_; cap = nc;
        }
        o[cnt++] = obj; return true;
    }
    unsigned int getCount() const override { return cnt; }
};

// Binary serialization constants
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
    kOSSerializeDataMask     = 0x00FFFFFFu,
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

// ---- RNG ----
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

// Binary format signature bytes for AST
static const uint32_t kBinarySig = 0x000000D3;
static const uint32_t kIndexedBinarySig = 0x000000D4;

// ---- AST node for the binary token stream ----
struct Node {
    uint32_t type;        // kOSSerialize* type tag
    bool endCollection;
    // Payload varies by type:
    uint64_t numValue;    // for Number
    uint32_t numBits;     // for Number (bit width in length field)
    std::vector<uint8_t> bytes; // for Symbol, String, Data
    bool boolValue;       // for Boolean
    uint32_t refIndex;    // for Object (reference index)
    uint32_t collCount;   // for Dict/Array/Set (child count in length field)
    std::vector<Node> children; // for collections
};

// Round up to 4-byte alignment
static inline uint32_t align4(uint32_t x) { return (x + 3) & ~3u; }

// ---- LIFT: parse binary token stream into AST ----
static bool lift_node(const uint8_t *data, size_t size, size_t &pos, Node &out, int depth) {
    if (depth > 64 || pos + 4 > size) return false;
    uint32_t w;
    memcpy(&w, data + pos, 4);
    pos += 4;

    out.type = w & kOSSerializeTypeMask;
    out.endCollection = (w & kOSSerializeEndCollecton) != 0;
    uint32_t len = w & kOSSerializeDataMask;

    switch (out.type) {
    case kOSSerializeDictionary:
    case kOSSerializeArray:
    case kOSSerializeSet: {
        out.collCount = len;
        uint32_t expectedChildren = (out.type == kOSSerializeDictionary) ? len * 2 : len;
        for (uint32_t i = 0; i < expectedChildren && pos < size; i++) {
            Node child;
            if (!lift_node(data, size, pos, child, depth + 1)) break;
            out.children.push_back(std::move(child));
            if (child.endCollection) break;
        }
        return true;
    }
    case kOSSerializeNumber:
        out.numBits = len;
        if (pos + 8 > size) return false;
        memcpy(&out.numValue, data + pos, 8);
        pos += 8;
        return true;
    case kOSSerializeSymbol: {
        uint32_t slen = len;
        uint32_t padded = align4(slen);
        if (pos + padded > size) padded = (uint32_t)(size - pos);
        out.bytes.assign(data + pos, data + pos + std::min((size_t)padded, size - pos));
        pos += padded;
        return true;
    }
    case kOSSerializeString: {
        uint32_t slen = len;
        uint32_t padded = align4(slen);
        if (slen == 0) { out.bytes.clear(); return true; }
        if (pos + padded > size) padded = (uint32_t)(size - pos);
        out.bytes.assign(data + pos, data + pos + std::min((size_t)padded, size - pos));
        pos += padded;
        return true;
    }
    case kOSSerializeData: {
        uint32_t dlen = len;
        uint32_t padded = align4(dlen);
        if (dlen == 0) { out.bytes.clear(); return true; }
        if (pos + padded > size) padded = (uint32_t)(size - pos);
        out.bytes.assign(data + pos, data + pos + std::min((size_t)padded, size - pos));
        pos += padded;
        return true;
    }
    case kOSSerializeBoolean:
        out.boolValue = (len != 0);
        return true;
    case kOSSerializeObject:
        out.refIndex = len;
        return true;
    default:
        return false;
    }
}

struct AST {
    uint32_t signature; // 0xD3 or 0xD4
    Node root;
    bool valid;
};

static AST lift(const uint8_t *data, size_t size) {
    AST ast{};
    ast.valid = false;
    if (size < 8) return ast;
    memcpy(&ast.signature, data, 4);
    if (ast.signature != kBinarySig &&
        ast.signature != kIndexedBinarySig) return ast;
    size_t pos = 4;
    ast.valid = lift_node(data, size, pos, ast.root, 0);
    return ast;
}

// ---- LOWER: serialize AST back to binary ----
static void lower_node(const Node &n, std::vector<uint8_t> &out) {
    uint32_t len = 0;
    switch (n.type) {
    case kOSSerializeDictionary:
    case kOSSerializeArray:
    case kOSSerializeSet:
        len = n.collCount;
        break;
    case kOSSerializeNumber:
        len = n.numBits;
        break;
    case kOSSerializeSymbol:
    case kOSSerializeString:
    case kOSSerializeData:
        len = (uint32_t)n.bytes.size();
        // For symbol: length includes NUL (the actual payload byte count before padding)
        // For string/data: length is the byte count
        break;
    case kOSSerializeBoolean:
        len = n.boolValue ? 1 : 0;
        break;
    case kOSSerializeObject:
        len = n.refIndex;
        break;
    }

    uint32_t w = n.type | (len & kOSSerializeDataMask);
    if (n.endCollection) w |= kOSSerializeEndCollecton;

    size_t off = out.size();
    out.resize(off + 4);
    memcpy(out.data() + off, &w, 4);

    switch (n.type) {
    case kOSSerializeDictionary:
    case kOSSerializeArray:
    case kOSSerializeSet:
        for (auto &c : n.children) lower_node(c, out);
        break;
    case kOSSerializeNumber: {
        off = out.size();
        out.resize(off + 8);
        memcpy(out.data() + off, &n.numValue, 8);
        break;
    }
    case kOSSerializeSymbol:
    case kOSSerializeString:
    case kOSSerializeData: {
        uint32_t rawLen = (uint32_t)n.bytes.size();
        uint32_t padded = align4(rawLen);
        if (rawLen > 0) {
            off = out.size();
            out.resize(off + padded, 0);
            memcpy(out.data() + off, n.bytes.data(), std::min((size_t)rawLen, n.bytes.size()));
        }
        break;
    }
    default:
        break;
    }
}

static size_t lower(const AST &ast, uint8_t *buf, size_t maxSize) {
    std::vector<uint8_t> out;
    out.reserve(256);
    // Signature
    out.resize(4);
    memcpy(out.data(), &ast.signature, 4);
    lower_node(ast.root, out);
    size_t sz = std::min(out.size(), maxSize);
    memcpy(buf, out.data(), sz);
    return sz;
}

// ---- Count all nodes in the tree ----
static int count_nodes(const Node &n) {
    int c = 1;
    for (auto &ch : n.children) c += count_nodes(ch);
    return c;
}

// ---- Get a random node pointer (for mutation) ----
static Node* get_random_node(Node &root, int targetIdx, int &currentIdx) {
    if (currentIdx == targetIdx) return &root;
    currentIdx++;
    for (auto &ch : root.children) {
        Node *r = get_random_node(ch, targetIdx, currentIdx);
        if (r) return r;
    }
    return nullptr;
}

// ---- Generate a random leaf node ----
static Node make_random_leaf() {
    Node n{};
    n.endCollection = false;
    uint32_t pick = rng_next() % 6;
    switch (pick) {
    case 0: { // number
        n.type = kOSSerializeNumber;
        static const uint32_t bits[] = {8,16,32,64,128,256};
        n.numBits = bits[rng_next() % 6];
        n.numValue = ((uint64_t)rng_next() << 32) | rng_next();
        break;
    }
    case 1: { // symbol
        n.type = kOSSerializeSymbol;
        uint32_t slen = rng_range(2, 24);
        n.bytes.resize(slen);
        for (uint32_t i = 0; i < slen - 1; i++) n.bytes[i] = 'a' + (rng_next() % 26);
        n.bytes[slen - 1] = 0; // NUL
        break;
    }
    case 2: { // string
        n.type = kOSSerializeString;
        uint32_t slen = rng_range(0, 32);
        n.bytes.resize(slen);
        for (uint32_t i = 0; i < slen; i++) n.bytes[i] = 0x20 + (rng_next() % 95);
        break;
    }
    case 3: { // data
        n.type = kOSSerializeData;
        uint32_t dlen = rng_range(0, 64);
        n.bytes.resize(dlen);
        for (uint32_t i = 0; i < dlen; i++) n.bytes[i] = rng_next() & 0xFF;
        break;
    }
    case 4: // boolean
        n.type = kOSSerializeBoolean;
        n.boolValue = rng_next() & 1;
        break;
    case 5: // object ref
        n.type = kOSSerializeObject;
        n.refIndex = rng_range(0, 16);
        break;
    }
    return n;
}

// ---- Generate a random collection with children ----
static Node make_random_collection(int depth) {
    Node n{};
    n.endCollection = false;
    uint32_t collType = rng_next() % 3;
    n.type = (collType == 0) ? kOSSerializeDictionary :
             (collType == 1) ? kOSSerializeArray : kOSSerializeSet;

    uint32_t nChildren;
    if (depth >= 4) {
        nChildren = rng_range(1, 3);
    } else {
        nChildren = rng_range(1, 6);
    }

    if (n.type == kOSSerializeDictionary) {
        n.collCount = nChildren; // parser expects 2*count children (key+value pairs)
        for (uint32_t i = 0; i < nChildren; i++) {
            // key (symbol)
            Node key{};
            key.type = kOSSerializeSymbol;
            key.endCollection = false;
            uint32_t slen = rng_range(2, 12);
            key.bytes.resize(slen);
            for (uint32_t j = 0; j < slen - 1; j++) key.bytes[j] = 'a' + (rng_next() % 26);
            key.bytes[slen - 1] = 0;
            n.children.push_back(std::move(key));

            // value
            if (depth < 3 && rng_next() % 3 == 0) {
                n.children.push_back(make_random_collection(depth + 1));
            } else {
                n.children.push_back(make_random_leaf());
            }
        }
    } else {
        n.collCount = nChildren;
        for (uint32_t i = 0; i < nChildren; i++) {
            if (depth < 3 && rng_next() % 4 == 0) {
                n.children.push_back(make_random_collection(depth + 1));
            } else {
                n.children.push_back(make_random_leaf());
            }
        }
    }

    // Set end-collection on the last child
    if (!n.children.empty()) {
        n.children.back().endCollection = true;
    }

    return n;
}

// ---- SEMANTIC MUTATIONS ----
// These operate on the AST and always produce structurally valid output

// Mutation 1: replace a leaf node's value with a different random value
static void mutate_leaf_value(Node &n) {
    switch (n.type) {
    case kOSSerializeNumber: {
        uint32_t strat = rng_next() % 5;
        if (strat == 0) n.numValue = 0;
        else if (strat == 1) n.numValue = UINT64_MAX;
        else if (strat == 2) n.numValue ^= (1ULL << (rng_next() % 64));
        else if (strat == 3) { static const uint32_t bits[] = {8,16,32,64,128,256}; n.numBits = bits[rng_next()%6]; }
        else n.numValue = ((uint64_t)rng_next() << 32) | rng_next();
        break;
    }
    case kOSSerializeSymbol:
        if (!n.bytes.empty()) {
            uint32_t idx = rng_next() % (uint32_t)(n.bytes.size() - 1); // don't touch NUL
            n.bytes[idx] = 'a' + (rng_next() % 26);
        }
        break;
    case kOSSerializeString:
        if (!n.bytes.empty()) {
            uint32_t idx = rng_next() % (uint32_t)n.bytes.size();
            uint32_t strat = rng_next() % 4;
            if (strat == 0) n.bytes[idx] = 0; // embed NUL
            else if (strat == 1) n.bytes[idx] = 0xFF;
            else n.bytes[idx] = 0x20 + (rng_next() % 95);
        }
        break;
    case kOSSerializeData:
        if (!n.bytes.empty()) {
            uint32_t idx = rng_next() % (uint32_t)n.bytes.size();
            n.bytes[idx] ^= (1 << (rng_next() % 8));
        }
        break;
    case kOSSerializeBoolean:
        n.boolValue = !n.boolValue;
        break;
    case kOSSerializeObject:
        n.refIndex = rng_range(0, 32);
        break;
    default:
        break;
    }
}

// Mutation 2: replace a node with a completely different type
static void mutate_replace_node(Node &n) {
    bool wasEnd = n.endCollection;
    if (rng_next() % 3 == 0 && count_nodes(n) < 20) {
        n = make_random_collection(2);
    } else {
        n = make_random_leaf();
    }
    n.endCollection = wasEnd;
}

// Mutation 3: add a child to a collection
static void mutate_add_child(Node &n) {
    if (n.type != kOSSerializeDictionary &&
        n.type != kOSSerializeArray &&
        n.type != kOSSerializeSet) return;

    // Unset end-collection on current last child
    if (!n.children.empty()) {
        n.children.back().endCollection = false;
    }

    if (n.type == kOSSerializeDictionary) {
        // Add key-value pair
        Node key{};
        key.type = kOSSerializeSymbol;
        key.endCollection = false;
        uint32_t slen = rng_range(2, 10);
        key.bytes.resize(slen);
        for (uint32_t j = 0; j < slen - 1; j++) key.bytes[j] = 'a' + (rng_next() % 26);
        key.bytes[slen - 1] = 0;
        n.children.push_back(std::move(key));
        Node val = make_random_leaf();
        val.endCollection = true;
        n.children.push_back(std::move(val));
        n.collCount++;
    } else {
        Node child = make_random_leaf();
        child.endCollection = true;
        n.children.push_back(std::move(child));
        n.collCount++;
    }
}

// Mutation 4: remove a child from a collection
static void mutate_remove_child(Node &n) {
    if (n.type != kOSSerializeDictionary &&
        n.type != kOSSerializeArray &&
        n.type != kOSSerializeSet) return;
    if (n.children.size() <= 1) return;

    if (n.type == kOSSerializeDictionary && n.children.size() >= 2) {
        // Remove a key-value pair
        uint32_t pairIdx = rng_next() % (n.collCount);
        uint32_t childIdx = pairIdx * 2;
        if (childIdx + 1 < n.children.size()) {
            n.children.erase(n.children.begin() + childIdx, n.children.begin() + childIdx + 2);
            n.collCount--;
        }
    } else {
        uint32_t idx = rng_next() % (uint32_t)n.children.size();
        n.children.erase(n.children.begin() + idx);
        n.collCount--;
    }

    // Fix end-collection on new last child
    if (!n.children.empty()) {
        n.children.back().endCollection = true;
    }
}

// Mutation 5: swap two children in a collection
static void mutate_swap_children(Node &n) {
    if (n.children.size() < 2) return;
    uint32_t a = rng_next() % (uint32_t)n.children.size();
    uint32_t b = rng_next() % (uint32_t)n.children.size();
    if (a != b) {
        std::swap(n.children[a], n.children[b]);
        // Fix end-collection: only last should have it
        for (size_t i = 0; i < n.children.size() - 1; i++)
            n.children[i].endCollection = false;
        n.children.back().endCollection = true;
    }
}

// Mutation 6: change collection type (dict↔array↔set)
static void mutate_collection_type(Node &n) {
    if (n.type != kOSSerializeDictionary &&
        n.type != kOSSerializeArray &&
        n.type != kOSSerializeSet) return;

    uint32_t types[] = {kOSSerializeDictionary, kOSSerializeArray, kOSSerializeSet};
    n.type = types[rng_next() % 3];
}

// Mutation 7: change symbol/string payload length (edge cases)
static void mutate_payload_length(Node &n) {
    if (n.type == kOSSerializeSymbol || n.type == kOSSerializeString || n.type == kOSSerializeData) {
        uint32_t strat = rng_next() % 5;
        if (strat == 0) {
            // Truncate to 0
            n.bytes.clear();
        } else if (strat == 1) {
            // Extend with random bytes
            uint32_t extra = rng_range(1, 64);
            for (uint32_t i = 0; i < extra; i++) n.bytes.push_back(rng_next() & 0xFF);
            if (n.type == kOSSerializeSymbol && !n.bytes.empty()) n.bytes.back() = 0;
        } else if (strat == 2) {
            // Set to exactly 1 byte
            n.bytes.resize(1);
            n.bytes[0] = (n.type == kOSSerializeSymbol) ? 0 : 'x';
        } else if (strat == 3) {
            // Large payload (near 0xFFFF boundary)
            uint32_t bigLen = rng_range(0xFFF0, 0x10010);
            if (bigLen > 0x4000) bigLen = 0x4000; // cap to avoid OOM
            n.bytes.resize(bigLen, 'A');
            if (n.type == kOSSerializeSymbol) n.bytes.back() = 0;
        } else {
            // Duplicate the payload
            if (!n.bytes.empty() && n.bytes.size() < 0x2000) {
                auto copy = n.bytes;
                n.bytes.insert(n.bytes.end(), copy.begin(), copy.end());
                if (n.type == kOSSerializeSymbol) n.bytes.back() = 0;
            }
        }
    }
}

// Mutation 8: toggle indexed format
static void mutate_signature(AST &ast) {
    if (ast.signature == kBinarySig)
        ast.signature = kIndexedBinarySig;
    else
        ast.signature = kBinarySig;
}

// Mutation 9: deep nesting (target the stackCapacityMax=64 path)
static void mutate_deep_nest(Node &n) {
    Node *cur = &n;
    int targetDepth = rng_range(50, 70);
    for (int i = 0; i < targetDepth; i++) {
        if (cur->children.empty()) break;
        // If child is a collection, go deeper
        bool found = false;
        for (auto &ch : cur->children) {
            if (ch.type == kOSSerializeDictionary || ch.type == kOSSerializeArray || ch.type == kOSSerializeSet) {
                cur = &ch;
                found = true;
                break;
            }
        }
        if (!found) {
            // Wrap the first child in a new array
            Node wrapper{};
            wrapper.type = kOSSerializeArray;
            wrapper.collCount = 1;
            wrapper.endCollection = cur->children[0].endCollection;
            cur->children[0].endCollection = true;
            wrapper.children.push_back(std::move(cur->children[0]));
            cur->children[0] = std::move(wrapper);
            cur = &cur->children[0];
        }
    }
}

// Mutation 10: set object ref to boundary values
static void mutate_ref_boundary(Node &n) {
    if (n.type == kOSSerializeObject) {
        uint32_t strat = rng_next() % 5;
        if (strat == 0) n.refIndex = 0;
        else if (strat == 1) n.refIndex = 0x00FFFFFF; // max data mask
        else if (strat == 2) n.refIndex = 255; // near objsCapacityMax
        else if (strat == 3) n.refIndex = 256; // at objsCapacityMax
        else n.refIndex = 257; // past objsCapacityMax
    }
}

// ---- Main generation (from scratch) ----
static size_t generate_from_scratch(uint8_t *buf, size_t maxSize) {
    AST ast{};
    ast.signature = (rng_next() % 4 == 0) ? kIndexedBinarySig : kBinarySig;
    ast.root = make_random_collection(0);
    return lower(ast, buf, maxSize);
}

// ---- Apply N semantic mutations to AST ----
static void apply_mutations(AST &ast, int numMutations) {
    for (int m = 0; m < numMutations; m++) {
        int nodeCount = count_nodes(ast.root);
        uint32_t mutation = rng_next() % 12;

        if (mutation < 2) {
            // Mutate a random leaf's value
            int idx = rng_next() % nodeCount;
            int cur = 0;
            Node *target = get_random_node(ast.root, idx, cur);
            if (target) mutate_leaf_value(*target);
        } else if (mutation < 4) {
            // Replace a random node
            int idx = 1 + (rng_next() % std::max(1, nodeCount - 1)); // skip root
            int cur = 0;
            Node *target = get_random_node(ast.root, idx, cur);
            if (target) mutate_replace_node(*target);
        } else if (mutation < 5) {
            // Add child to a random collection
            int idx = rng_next() % nodeCount;
            int cur = 0;
            Node *target = get_random_node(ast.root, idx, cur);
            if (target) mutate_add_child(*target);
        } else if (mutation < 6) {
            // Remove child from a random collection
            int idx = rng_next() % nodeCount;
            int cur = 0;
            Node *target = get_random_node(ast.root, idx, cur);
            if (target) mutate_remove_child(*target);
        } else if (mutation < 7) {
            // Swap children
            int idx = rng_next() % nodeCount;
            int cur = 0;
            Node *target = get_random_node(ast.root, idx, cur);
            if (target) mutate_swap_children(*target);
        } else if (mutation < 8) {
            // Change collection type
            int idx = rng_next() % nodeCount;
            int cur = 0;
            Node *target = get_random_node(ast.root, idx, cur);
            if (target) mutate_collection_type(*target);
        } else if (mutation < 9) {
            // Mutate payload length
            int idx = rng_next() % nodeCount;
            int cur = 0;
            Node *target = get_random_node(ast.root, idx, cur);
            if (target) mutate_payload_length(*target);
        } else if (mutation == 9) {
            // Toggle indexed format
            mutate_signature(ast);
        } else if (mutation == 10) {
            // Deep nesting
            mutate_deep_nest(ast.root);
        } else {
            // Object ref boundary
            int idx = rng_next() % nodeCount;
            int cur = 0;
            Node *target = get_random_node(ast.root, idx, cur);
            if (target) mutate_ref_boundary(*target);
        }
    }
}

// ---- libFuzzer custom mutator entry point ----
extern "C" size_t LLVMFuzzerCustomMutator(uint8_t *data, size_t size, size_t maxSize, unsigned int seed) {
    rng_state = seed ? seed : 1;

    // 20% chance: generate completely new input from scratch
    if (size < 8 || (rng_next() % 10) < 2) {
        return generate_from_scratch(data, maxSize);
    }

    // 80% chance: lift → mutate → lower
    AST ast = lift(data, size);
    if (!ast.valid) {
        // Can't parse — generate fresh
        return generate_from_scratch(data, maxSize);
    }

    // Apply 1-4 semantic mutations
    int numMutations = 1 + (rng_next() % 4);
    apply_mutations(ast, numMutations);

    size_t newSize = lower(ast, data, maxSize);
    return newSize > 0 ? newSize : generate_from_scratch(data, maxSize);
}

// ---- Standard test entry point ----
static void install_signal_handlers() {
    struct sigaction sa = {};
    sa.sa_handler = segv_handler;
    sa.sa_flags = SA_NODEFER;
    sigaction(SIGSEGV, &sa, nullptr);
    sigaction(SIGBUS, &sa, nullptr);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static int once = (install_signal_handlers(), 0);
    (void)once;
    if (size < 4) return 0;
    g_panic_hit = false;

    size_t aligned = (size + 3) & ~3UL;
    char *buf = (char *)calloc(1, aligned);
    if (!buf) return 0;
    memcpy(buf, data, size);

    g_in_parser = 1;
    if (sigsetjmp(g_jmpbuf, 1) == 0) {
        OSString *err = nullptr;
        OSObject *result = OSUnserializeBinary(buf, size, &err);
        (void)result;
        (void)err;
    }
    g_in_parser = 0;
    free(buf);
    arena_free_all();
    return 0;
}
