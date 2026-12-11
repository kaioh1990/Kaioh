// White-box fuzzer for OSUnserializeBinary — v5
// Key fix: arena allocator bulk-frees all objects after each test case
// Eliminates memory leak from retain/release cycles in stubs
// CRITICAL: kfree_type must be no-op (arena owns all memory)
// Build: /opt/homebrew/opt/llvm/bin/clang++ -g -O1 -fsanitize=fuzzer,address,undefined \
//        -std=c++17 -I. -Wno-macro-redefined -Wno-gnu-designator -DARENA_MODE \
//        -o osunserialize_binary_fuzz_v5 osunserialize_binary_fuzz_v5.cpp
// Run:   ./osunserialize_binary_fuzz_v5 corpus_binary_v6 -fork=4 -max_len=16384 -timeout=5 -rss_limit_mb=1024
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <cstdio>
#include <new>
#include <vector>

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
    virtual void release() { /* no-op: arena handles cleanup */ }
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
    ~OSSharedPtr(){/* arena */}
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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;

    uint8_t selector = data[0];
    const uint8_t *body = data + 1;
    size_t bodySize = size - 1;

    size_t totalSize = 4 + bodySize;
    size_t aligned = (totalSize + 3) & ~3UL;
    char *buf = (char *)calloc(1, aligned);
    if (!buf) return 0;

    if (selector < 0x80) {
        buf[0] = '\xD3';
    } else {
        buf[0] = '\xD4';
    }
    memcpy(buf + 4, body, bodySize);

    OSString *err = nullptr;
    OSObject *result = OSUnserializeBinary(buf, totalSize, &err);
    (void)result;
    (void)err;
    free(buf);
    arena_free_all();
    return 0;
}
