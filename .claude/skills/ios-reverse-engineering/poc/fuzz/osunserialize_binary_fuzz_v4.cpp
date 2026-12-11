// White-box fuzzer for OSUnserializeBinary — v4
// Fixes: capacity caps in container stubs (match kernel objsCapacityMax=16M),
//        constructor syntax, realloc caps in setObject
// Build: /opt/homebrew/opt/llvm/bin/clang++ -g -O1 -fsanitize=fuzzer,address,undefined \
//        -std=c++17 -I. -Wno-macro-redefined -Wno-gnu-designator \
//        -o osunserialize_binary_fuzz_v4 osunserialize_binary_fuzz_v4.cpp
// Run:   ./osunserialize_binary_fuzz_v4 corpus_binary_v4 -fork=4 -max_len=65536 -timeout=10 -rss_limit_mb=2048
//
// Key design:
//   - OSString::withCString uses strnlen (matches real kernel initWithStringOfLength)
//   - Container stubs cap at 4096 entries (kernel caps at 16M via objsCapacityMax)
//   - setAtIndex macro from real kernel source enforces its own cap
//   - First byte selects format: 0x00-0x7F = standard binary (D3), 0x80-0xFF = indexed (D4)
//
// Requires alongside:
//   - OSSerializeBinary_func_trimmed.h (extracted OSUnserializeBinary function)
//   - binary_fuzz_fixes.h (kfree_type define)

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <cstdio>
#include <new>

#define KERNEL 1
#define os_add_overflow __builtin_add_overflow
#define os_mul_overflow __builtin_mul_overflow
#define IOLog(...)
#define kprintf(...)
#define panic(...) __builtin_trap()
#define bcopy(s,d,l) memcpy(d,s,l)
#define bzero(p,l) memset(p,0,l)
#define DEBG(fmt, args ...)

class OSObject {
public:
    int refCount;
    OSObject() : refCount(1) {}
    virtual ~OSObject() {}
    virtual void retain() const { const_cast<OSObject*>(this)->refCount++; }
    virtual void release() { if (--refCount <= 0) delete this; }
};

class OSString : public OSObject {
    char *s; size_t l;
public:
    OSString(const char *cs, size_t cl) : s((char*)malloc(cl+1)), l(cl) { if(cs&&cl) memcpy(s,cs,cl); s[cl]=0; }
    ~OSString() { free(s); }
    const char *getCStringNoCopy() const { return s; }
    unsigned int getLength() const { return (unsigned int)l; }
    static OSString *withCString(const char *cs, size_t cl) {
        if (!cs) return nullptr;
        if (cl >= (1U << 24)) return nullptr;
        size_t actual = strnlen(cs, cl);
        if (actual < cl) cl = actual;
        return new OSString(cs, cl);
    }
    static OSString *withCString(const char *cs) {
        if (!cs) return nullptr;
        return new OSString(cs, strlen(cs));
    }
    static OSString *withString(OSString *o) { return new OSString(o->s, o->l); }
};

class OSSymbol : public OSString {
public:
    OSSymbol(const char *cs) : OSString(cs, strlen(cs)) {}
    static OSSymbol *withCString(const char *cs) { return new OSSymbol(cs); }
    static OSSymbol *withString(OSString *s) { return new OSSymbol(s->getCStringNoCopy()); }
};

class OSData : public OSObject {
    void *d; size_t l;
public:
    OSData(const void *dd, size_t ll) : d(malloc(ll?ll:1)), l(ll) { if(dd&&ll) memcpy(d,dd,ll); }
    ~OSData() { free(d); }
    static OSData *withBytes(const void *dd, size_t ll) { return new OSData(dd, ll); }
};

class OSNumber : public OSObject {
    uint64_t v; unsigned b;
public:
    OSNumber(uint64_t vv, unsigned bb) : v(vv), b(bb) {}
    static OSNumber *withNumber(uint64_t vv, unsigned bb) { return new OSNumber(vv, bb); }
    static OSNumber *withFloat(float f) { uint32_t i; memcpy(&i,&f,4); return new OSNumber(i, 32); }
    static OSNumber *withDouble(double d) { uint64_t i; memcpy(&i,&d,8); return new OSNumber(i, 64); }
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
    ~OSSharedPtr(){if(p)p->release();}
    T*operator->()const{return p;} operator T*()const{return p;}
    OSSharedPtr&operator=(T*pp){if(p)p->release();p=pp;return*this;}
};

static const unsigned kStubCapMax = 4096;

class OSDictionary : public OSObject {
    struct E{OSSymbol*k;OSObject*v;};
    E*e;unsigned cnt,cap;
public:
    OSDictionary(unsigned c) : e(nullptr), cnt(0), cap(c > kStubCapMax ? kStubCapMax : (c ? c : 1)) {
        e = (E*)calloc(cap, sizeof(E));
    }
    ~OSDictionary(){for(unsigned i=0;i<cnt;i++){if(e[i].k)e[i].k->release();if(e[i].v)e[i].v->release();}free(e);}
    static OSDictionary*withCapacity(unsigned c){return new OSDictionary(c);}
    bool setObject(const OSSymbol*k,OSObject*v){
        if(cnt>=cap){
            unsigned nc=cap?cap*2:4;
            if(nc>kStubCapMax) return false;
            e=(E*)realloc(e,nc*sizeof(E));
            memset(&e[cap],0,(nc-cap)*sizeof(E));
            cap=nc;
        }
        e[cnt].k=(OSSymbol*)k;k->retain();e[cnt].v=v;v->retain();cnt++;return true;
    }
};

class OSArray : public OSObject {
    OSObject**o;unsigned cnt,cap;
public:
    OSArray(unsigned c) : o(nullptr), cnt(0), cap(c > kStubCapMax ? kStubCapMax : (c ? c : 1)) {
        o = (OSObject**)calloc(cap, sizeof(OSObject*));
    }
    ~OSArray(){for(unsigned i=0;i<cnt;i++)if(o[i])o[i]->release();free(o);}
    static OSArray*withCapacity(unsigned c){return new OSArray(c);}
    bool setObject(OSObject*obj){
        if(cnt>=cap){
            unsigned nc=cap?cap*2:4;
            if(nc>kStubCapMax) return false;
            o=(OSObject**)realloc(o,nc*sizeof(OSObject*));
            memset(&o[cap],0,(nc-cap)*sizeof(OSObject*));
            cap=nc;
        }
        o[cnt++]=obj;obj->retain();return true;
    }
};

class OSSet : public OSObject {
    OSObject**o;unsigned cnt,cap;
public:
    OSSet(unsigned c) : o(nullptr), cnt(0), cap(c > kStubCapMax ? kStubCapMax : (c ? c : 1)) {
        o = (OSObject**)calloc(cap, sizeof(OSObject*));
    }
    ~OSSet(){for(unsigned i=0;i<cnt;i++)if(o[i])o[i]->release();free(o);}
    static OSSet*withCapacity(unsigned c){return new OSSet(c);}
    bool setObject(OSObject*obj){
        if(cnt>=cap){
            unsigned nc=cap?cap*2:4;
            if(nc>kStubCapMax) return false;
            o=(OSObject**)realloc(o,nc*sizeof(OSObject*));
            memset(&o[cap],0,(nc-cap)*sizeof(OSObject*));
            cap=nc;
        }
        o[cnt++]=obj;obj->retain();return true;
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
        decltype(A ## Array) _newA = (decltype(A ## Array)) realloc(A ## Array, _newCap * sizeof(A ## Array[0])); \
        if (!_newA) { ok = false; break; } \
        bzero(&_newA[A ## Capacity], (_newCap - A ## Capacity) * sizeof(A ## Array[0])); \
        A ## Array = _newA; \
        A ## Capacity = _newCap; \
    } \
    A ## Array[IDX] = O;

#define OSDynamicCast(type, obj) dynamic_cast<type *>(obj)
#include "binary_fuzz_fixes.h"
#include "OSSerializeBinary_func_trimmed.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;

    uint8_t selector = data[0];
    const uint8_t *body = data + 1;
    size_t bodySize = size - 1;

    size_t totalSize = 4 + bodySize;
    size_t aligned = (totalSize + 3) & ~3UL;
    char *buf = (char *)malloc(aligned);
    if (!buf) return 0;
    memset(buf, 0, aligned);

    if (selector < 0x80) {
        buf[0] = '\xD3'; buf[1] = 0; buf[2] = 0; buf[3] = 0;
    } else {
        buf[0] = '\xD4'; buf[1] = 0; buf[2] = 0; buf[3] = 0;
    }
    memcpy(buf + 4, body, bodySize);

    OSString *err = nullptr;
    OSObject *result = OSUnserializeBinary(buf, totalSize, &err);
    if (result) result->release();
    if (err) err->release();
    free(buf);
    return 0;
}
