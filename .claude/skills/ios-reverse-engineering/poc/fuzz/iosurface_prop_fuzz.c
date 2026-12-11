/*
 * iosurface_prop_fuzz.c — coverage-guided fuzzer for IOSurface property path
 *
 * This is the real target: the set_value / get_value / remove_value family
 * of IOSurface external methods, which take a serialized OSDictionary
 * through IOCFSerialize → kernel OSUnserializeXML → type-walking logic.
 *
 * The fuzzer:
 *   1. Creates a real IOSurface (so we have a valid surface ID)
 *   2. Serializes the fuzzer's bytes as an IOKit XML or binary plist dict
 *   3. Fires it at the property selectors (6=get, 9=set, 10=remove)
 *   4. Also tries create (sel 0) with malformed property dicts
 *
 * This exercises the kernel's deserialization + type-walking path with
 * coverage guidance, which is where the real bugs live.
 *
 * Build (requires Homebrew LLVM):
 *   /opt/homebrew/opt/llvm/bin/clang -g -O1 \
 *       -fsanitize=fuzzer,address,undefined \
 *       -framework IOKit -framework CoreFoundation \
 *       -framework IOSurface \
 *       -o iosurface_prop_fuzz iosurface_prop_fuzz.c
 *
 * Run:
 *   mkdir -p corpus_prop seeds_prop
 *   ./iosurface_prop_fuzz corpus_prop seeds_prop \
 *       -max_len=8192 -jobs=4 -workers=4
 */

#include <IOKit/IOKitLib.h>
#include <CoreFoundation/CoreFoundation.h>
#include <IOSurface/IOSurface.h>
#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static io_connect_t g_conn = 0;
static uint32_t g_surface_id = 0;
static int g_init_done = 0;

static void ensure_init(void) {
    if (g_init_done) return;
    g_init_done = 1;

    /* Open IOSurfaceRoot user client */
    io_service_t svc = IOServiceGetMatchingService(
        kIOMainPortDefault, IOServiceMatching("IOSurfaceRoot"));
    if (!svc) {
        fprintf(stderr, "FATAL: IOSurfaceRoot not found\n");
        _exit(1);
    }
    kern_return_t kr = IOServiceOpen(svc, mach_task_self(), 0, &g_conn);
    IOObjectRelease(svc);
    if (kr != KERN_SUCCESS) {
        fprintf(stderr, "FATAL: IOServiceOpen failed: 0x%x\n", kr);
        _exit(1);
    }

    /* Create a real IOSurface so we have a valid surface ID for property ops */
    NSDictionary *props_dict = NULL;
    CFMutableDictionaryRef props = CFDictionaryCreateMutable(
        NULL, 0, &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks);
    int vals[] = {64, 64, 256, 4, 16384};
    CFStringRef keys[] = {
        CFSTR("IOSurfaceWidth"), CFSTR("IOSurfaceHeight"),
        CFSTR("IOSurfaceBytesPerRow"), CFSTR("IOSurfaceBytesPerElement"),
        CFSTR("IOSurfaceAllocSize")
    };
    for (int i = 0; i < 5; i++) {
        CFNumberRef n = CFNumberCreate(NULL, kCFNumberIntType, &vals[i]);
        CFDictionarySetValue(props, keys[i], n);
        CFRelease(n);
    }

    IOSurfaceRef surf = IOSurfaceCreate(props);
    CFRelease(props);

    if (surf) {
        g_surface_id = IOSurfaceGetID(surf);
        fprintf(stderr, "[fuzz] Created IOSurface ID=%u\n", g_surface_id);
    } else {
        fprintf(stderr, "[fuzz] IOSurfaceCreate failed, using ID=1\n");
        g_surface_id = 1;
    }

    fprintf(stderr, "[fuzz] IOSurfaceRoot conn=0x%x, ready\n", g_conn);
}

/*
 * Wire format:
 *   [0]     selector: 0=create, 6=get_value, 9=set_value, 10=remove_value
 *   [1]     format: 0=raw struct, 1=wrap in XML dict tags, 2=prepend bplist00
 *   [2..3]  scalar_count (0-4)
 *   [4..]   payload (struct input bytes)
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    ensure_init();

    if (size < 5) return 0;

    /* Decode wire format */
    uint32_t sel_idx = data[0] % 4;
    uint32_t selectors[] = {0, 6, 9, 10};
    uint32_t selector = selectors[sel_idx];

    uint8_t format = data[1] % 3;
    uint32_t n_scalar = data[2] % 5;  /* 0-4 scalars */

    const uint8_t *payload = data + 4;
    size_t payload_len = size - 4;

    /* Build scalar inputs — first scalar is always the surface ID
     * for selectors that need it (6, 9, 10) */
    uint64_t scalar_in[4] = {0};
    if (selector != 0 && n_scalar > 0) {
        scalar_in[0] = g_surface_id;
    }
    /* Fill remaining scalars from the data byte at [3] */
    if (n_scalar > 1) scalar_in[1] = data[3];
    if (n_scalar > 2) scalar_in[2] = data[3] ^ 0xFF;
    if (n_scalar > 3) scalar_in[3] = 0;

    /* Build struct input based on format */
    uint8_t struct_buf[8192];
    size_t struct_size = 0;

    switch (format) {
    case 0:
        /* Raw: pass fuzzer bytes directly as struct input */
        struct_size = payload_len;
        if (struct_size > sizeof(struct_buf)) struct_size = sizeof(struct_buf);
        memcpy(struct_buf, payload, struct_size);
        break;

    case 1: {
        /* Wrap in XML dict tags — the fuzzer mutates the CONTENT of a dict,
         * which is what reaches the type-walker after XML parsing. */
        const char *prefix = "<dict>";
        const char *suffix = "</dict>";
        size_t plen = strlen(prefix);
        size_t slen = strlen(suffix);
        if (plen + payload_len + slen > sizeof(struct_buf))
            payload_len = sizeof(struct_buf) - plen - slen;
        memcpy(struct_buf, prefix, plen);
        memcpy(struct_buf + plen, payload, payload_len);
        memcpy(struct_buf + plen + payload_len, suffix, slen);
        struct_size = plen + payload_len + slen;
        break;
    }

    case 2: {
        /* Binary plist header + fuzzer bytes.
         * The kernel's deserializer checks for "bplist00" magic. */
        const char *hdr = "bplist00";
        size_t hlen = 8;
        if (hlen + payload_len > sizeof(struct_buf))
            payload_len = sizeof(struct_buf) - hlen;
        memcpy(struct_buf, hdr, hlen);
        memcpy(struct_buf + hlen, payload, payload_len);
        struct_size = hlen + payload_len;
        break;
    }
    }

    if (struct_size == 0) return 0;

    /* Fire at the kernel */
    uint64_t scalar_out[16] = {0};
    uint32_t scalar_out_count = 16;
    uint8_t struct_out[4096] = {0};
    size_t struct_out_size = sizeof(struct_out);

    IOConnectCallMethod(g_conn, selector,
        n_scalar > 0 ? scalar_in : NULL, n_scalar,
        struct_buf, struct_size,
        scalar_out, &scalar_out_count,
        struct_out, &struct_out_size);

    return 0;
}
