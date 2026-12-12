/*
 * IOSurface IOKit External Method Fuzzer
 * Targets the real kernel driver through IOKit external methods.
 * Focus: selectors with variable-length struct I/O, especially
 * set_gpu_policy_dict (double deserialization, minimal validation).
 *
 * Build: clang -O2 -framework IOKit -framework IOSurface -framework CoreFoundation \
 *        -o iosurface_iokit_fuzzer iosurface_iokit_fuzzer.c
 * Usage: ./iosurface_iokit_fuzzer [iterations] [selector]
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <time.h>
#include <signal.h>
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOSurface/IOSurfaceRef.h>

enum {
    SEL_SET_VALUE = 9,
    SEL_GET_VALUE = 10,
    SEL_REMOVE_VALUE = 11,
    SEL_SET_GPU_POLICY_DICT = 43,
    SEL_GET_PID_GPU_POLICY_DICT = 44,
    SEL_CREATE_MEMORY_POOL = 49,
    SEL_SET_DATA_PROPERTY = 53,
};

static io_connect_t conn = 0;
static uint32_t surface_id = 0;
static volatile int keep_running = 1;
static FILE *logfile = NULL;
static uint64_t total_calls = 0;
static uint64_t errors = 0;

void sighandler(int sig) { keep_running = 0; }

void log_msg(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stdout, fmt, ap);
    va_end(ap);
    if (logfile) { va_start(ap, fmt); vfprintf(logfile, fmt, ap); va_end(ap); fflush(logfile); }
}

#define OSBINARY_SIG 0x000000D3
#define OSBINARY_SIG_INDEXED 0x000000D4
#define kOSSerializeDictionary  0x01000000
#define kOSSerializeArray       0x02000000
#define kOSSerializeNumber      0x04000000
#define kOSSerializeSymbol      0x08000000
#define kOSSerializeString      0x09000000
#define kOSSerializeData        0x0A000000
#define kOSSerializeBoolean     0x0B000000
#define kOSSerializeObject      0x0C000000
#define kOSSerializeEndCollection 0x80000000

size_t build_valid_dict(uint8_t *buf, size_t maxlen) {
    if (maxlen < 32) return 0;
    uint32_t *p = (uint32_t *)buf;
    int i = 0;
    p[i++] = OSBINARY_SIG;
    p[i++] = kOSSerializeDictionary | kOSSerializeEndCollection | 1;
    p[i++] = kOSSerializeSymbol | 4;
    buf[i*4] = 't'; buf[i*4+1] = 'e'; buf[i*4+2] = 's'; buf[i*4+3] = 't'; i++;
    p[i++] = kOSSerializeNumber | kOSSerializeEndCollection | 32;
    p[i++] = 0x41414141;
    return i * 4;
}

void mutate_binary_serial(uint8_t *buf, size_t len) {
    int mutation = arc4random_uniform(11);
    size_t pos;
    switch (mutation) {
        case 0: pos = arc4random_uniform((uint32_t)len); buf[pos] ^= (1 << arc4random_uniform(8)); break;
        case 1: if (len >= 8) { pos = 4+(arc4random_uniform((uint32_t)(len/4-1))*4); buf[pos+3] = arc4random_uniform(16); } break;
        case 2: if (len >= 8) { pos = 4+(arc4random_uniform((uint32_t)(len/4-1))*4); *(uint32_t*)(buf+pos) = (*(uint32_t*)(buf+pos) & 0xFF000000) | 0x00FFFFFF; } break;
        case 3: if (len >= 8) { pos = arc4random_uniform((uint32_t)(len/4))*4; memset(buf+pos, 0, 4); } break;
        case 4: if (len >= 4) buf[0] = arc4random_uniform(256); break;
        case 5: if (len >= 8) { pos = 4+(arc4random_uniform((uint32_t)(len/4-1))*4); buf[pos+3] |= 0x80; } break;
        case 6: if (len >= 8) { pos = 4+(arc4random_uniform((uint32_t)(len/4-1))*4);
            uint32_t *wp = (uint32_t*)(buf+pos);
            if ((*wp & 0x0F000000) >= 0x08000000) *wp = (*wp & 0xFF000000) | 0x00100000; } break;
        case 7: if (len <= 2048) { size_t half=len/2; memmove(buf+half, buf, half); } break;
        case 8: if (len >= 8) { pos = 4+(arc4random_uniform((uint32_t)(len/4-1))*4);
            uint32_t types[] = {0x01000000,0x02000000,0x04000000,0x08000000,0x09000000,0x0A000000,0x0B000000,0x0C000000};
            *(uint32_t*)(buf+pos) = (*(uint32_t*)(buf+pos) & 0x80FFFFFF) | types[arc4random_uniform(8)]; } break;
        case 9: if (len >= 8) { *(uint32_t*)buf = OSBINARY_SIG_INDEXED; *(uint32_t*)(buf+4) = kOSSerializeObject|kOSSerializeEndCollection|0xFFFF; } break;
        case 10: for (int j=0;j<4;j++) { pos = arc4random_uniform((uint32_t)len); buf[pos] = arc4random_uniform(256); } break;
    }
}

void fuzz_selector(uint32_t sel, const char *name, int iterations,
    uint32_t sc_in_count, uint32_t sc_out_count, int has_struct_out) {
    log_msg("[*] Fuzzing sel %d: %s (%d iters)\n", sel, name, iterations);
    uint8_t buf[4096], outbuf[8192];

    for (int i = 0; i < iterations && keep_running; i++) {
        size_t len = build_valid_dict(buf, sizeof(buf));
        int nm = 1 + arc4random_uniform(3);
        for (int m = 0; m < nm; m++) mutate_binary_serial(buf, len);

        size_t send_len = len;
        if (arc4random_uniform(10) < 2)
            send_len = 1 + arc4random_uniform((uint32_t)len + 32);

        uint64_t sc_in[4] = {surface_id, 0, 0, 0};
        uint64_t sc_out[4] = {0};
        uint32_t soc = sc_out_count;
        size_t out_size = has_struct_out ? sizeof(outbuf) : 0;

        kern_return_t kr = IOConnectCallMethod(conn, sel,
            sc_in_count ? sc_in : NULL, sc_in_count,
            buf, send_len,
            sc_out_count ? sc_out : NULL, sc_out_count ? &soc : NULL,
            has_struct_out ? outbuf : NULL, has_struct_out ? &out_size : NULL);

        total_calls++;
        if (kr != KERN_SUCCESS && kr != (kern_return_t)0xe00002bc && kr != (kern_return_t)0xe00002c2) errors++;

        if (i % 10000 == 0)
            log_msg("  [sel%d] iter=%d calls=%llu errs=%llu kr=0x%x\n", sel, i, total_calls, errors, kr);
    }
}

int main(int argc, char **argv) {
    int iterations = 100000;
    int target_sel = -1;
    if (argc > 1) iterations = atoi(argv[1]);
    if (argc > 2) target_sel = atoi(argv[2]);

    signal(SIGINT, sighandler);
    signal(SIGTERM, sighandler);
    logfile = fopen("/tmp/static_re/iokit_fuzzer.log", "a");

    time_t now = time(NULL);
    log_msg("\n=== IOSurface IOKit Fuzzer === %s", ctime(&now));

    CFStringRef keys[] = {CFSTR("IOSurfaceWidth"), CFSTR("IOSurfaceHeight"),
                          CFSTR("IOSurfaceBytesPerElement"), CFSTR("IOSurfacePixelFormat")};
    int vals_raw[] = {32, 32, 4, 0x42475241};
    CFNumberRef vals[4];
    for (int i = 0; i < 4; i++) vals[i] = CFNumberCreate(NULL, kCFNumberIntType, &vals_raw[i]);
    CFDictionaryRef props = CFDictionaryCreate(NULL, (const void**)keys, (const void**)vals, 4,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    IOSurfaceRef surface = IOSurfaceCreate(props);
    CFRelease(props);
    for (int i = 0; i < 4; i++) CFRelease(vals[i]);

    if (!surface) { log_msg("[-] IOSurfaceCreate failed\n"); return 1; }
    surface_id = IOSurfaceGetID(surface);
    log_msg("[+] IOSurface ID: %u\n", surface_id);

    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IOSurfaceRoot"));
    if (!svc) { log_msg("[-] No IOSurfaceRoot\n"); return 1; }
    kern_return_t kr = IOServiceOpen(svc, mach_task_self(), 0, &conn);
    IOObjectRelease(svc);
    if (kr != KERN_SUCCESS) { log_msg("[-] IOServiceOpen: 0x%x\n", kr); return 1; }
    log_msg("[+] Connection: 0x%x\n", conn);

    time_t start = time(NULL);

    if (target_sel == -1 || target_sel == 43)
        fuzz_selector(43, "set_gpu_policy_dict", iterations, 0, 0, 0);
    if (target_sel == -1 || target_sel == 9)
        fuzz_selector(9, "set_value", iterations, 0, 0, 1);
    if (target_sel == -1 || target_sel == 10)
        fuzz_selector(10, "get_value", iterations, 0, 0, 1);
    if (target_sel == -1 || target_sel == 49)
        fuzz_selector(49, "create_memory_pool", iterations, 0, 2, 0);
    if (target_sel == -1 || target_sel == 53)
        fuzz_selector(53, "set_data_property", iterations, 2, 0, 0);

    time_t elapsed = time(NULL) - start;
    log_msg("\n=== Done === calls=%llu errs=%llu time=%llds rate=%.0f/s\n",
        total_calls, errors, elapsed > 0 ? (long long)elapsed : 0,
        elapsed > 0 ? (double)total_calls/elapsed : 0);

    IOServiceClose(conn);
    CFRelease(surface);
    if (logfile) fclose(logfile);
    return 0;
}
