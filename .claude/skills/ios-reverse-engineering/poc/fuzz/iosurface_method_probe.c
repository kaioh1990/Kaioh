// IOSurface external method prober
// Maps which selectors are reachable from userspace and what they accept
// Run this FIRST before the fuzzer to understand the attack surface
//
// Build: clang -g -O0 -framework IOKit -framework IOSurface \
//        -framework CoreFoundation -o iosurface_method_probe iosurface_method_probe.c
// Run:   ./iosurface_method_probe

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <mach/mach.h>
#include <IOKit/IOKitLib.h>
#include <IOSurface/IOSurface.h>

static io_connect_t g_conn = 0;
static uint32_t g_surface_id = 0;

static int setup(void) {
    CFMutableDictionaryRef props = CFDictionaryCreateMutable(
        kCFAllocatorDefault, 0,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);

    int width = 32, height = 32, bpe = 4, bpr = width * bpe;
    CFNumberRef w = CFNumberCreate(NULL, kCFNumberIntType, &width);
    CFNumberRef h = CFNumberCreate(NULL, kCFNumberIntType, &height);
    CFNumberRef b = CFNumberCreate(NULL, kCFNumberIntType, &bpe);
    CFNumberRef r = CFNumberCreate(NULL, kCFNumberIntType, &bpr);

    CFDictionarySetValue(props, CFSTR("IOSurfaceWidth"), w);
    CFDictionarySetValue(props, CFSTR("IOSurfaceHeight"), h);
    CFDictionarySetValue(props, CFSTR("IOSurfaceBytesPerElement"), b);
    CFDictionarySetValue(props, CFSTR("IOSurfaceBytesPerRow"), r);

    IOSurfaceRef surface = IOSurfaceCreate(props);
    CFRelease(props); CFRelease(w); CFRelease(h); CFRelease(b); CFRelease(r);

    if (!surface) {
        fprintf(stderr, "Failed to create IOSurface\n");
        return -1;
    }

    g_surface_id = IOSurfaceGetID(surface);
    printf("[+] Created IOSurface ID=%u\n", g_surface_id);

    io_service_t service = IOServiceGetMatchingService(
        kIOMainPortDefault,
        IOServiceMatching("IOSurfaceRoot"));
    if (!service) {
        fprintf(stderr, "Failed to find IOSurfaceRoot\n");
        return -1;
    }

    kern_return_t kr = IOServiceOpen(service, mach_task_self(), 0, &g_conn);
    IOObjectRelease(service);
    if (kr != KERN_SUCCESS) {
        fprintf(stderr, "Failed to open IOSurfaceRoot: 0x%x\n", kr);
        return -1;
    }
    printf("[+] IOSurfaceRoot connection=%u\n", g_conn);
    return 0;
}

static const char *kr_name(kern_return_t kr) {
    switch (kr) {
        case KERN_SUCCESS: return "SUCCESS";
        case KERN_INVALID_ARGUMENT: return "INVALID_ARGUMENT";
        case KERN_FAILURE: return "FAILURE";
        case KERN_NO_ACCESS: return "NO_ACCESS";
        case KERN_MEMORY_FAILURE: return "MEMORY_FAILURE";
        default: return "UNKNOWN";
    }
}

// Probe each selector with various input shapes
static void probe_selector(uint32_t sel, const char *name) {
    printf("\n=== Selector %u: %s ===\n", sel, name);

    // Test 1: No inputs at all
    kern_return_t kr = IOConnectCallMethod(g_conn, sel,
        NULL, 0, NULL, 0, NULL, NULL, NULL, NULL);
    printf("  no-input:          0x%x (%s)\n", kr, kr_name(kr));

    // Test 2: One scalar (surface_id)
    uint64_t s1[1] = { g_surface_id };
    kr = IOConnectCallMethod(g_conn, sel,
        s1, 1, NULL, 0, NULL, NULL, NULL, NULL);
    printf("  scalar[surfid]:    0x%x (%s)\n", kr, kr_name(kr));

    // Test 3: Scalar + minimal valid binary structure
    uint8_t valid_binary[] = {
        0xD3, 0x00, 0x00, 0x00,  // signature
        0x01, 0x00, 0x00, 0x01,  // dict(1)
        0x04, 0x00, 0x00, 0x08,  // symbol "key\0"
        'k', 'e', 'y', 0x00,
        0x01, 0x00, 0x00, 0x8b,  // boolean(true) + end
    };
    kr = IOConnectCallMethod(g_conn, sel,
        s1, 1, valid_binary, sizeof(valid_binary), NULL, NULL, NULL, NULL);
    printf("  scalar+binary:     0x%x (%s)\n", kr, kr_name(kr));

    // Test 4: Scalar + output structure
    uint8_t out_buf[4096];
    size_t out_size = sizeof(out_buf);
    uint64_t out_scalars[16];
    uint32_t out_scalar_cnt = 16;
    kr = IOConnectCallMethod(g_conn, sel,
        s1, 1, NULL, 0,
        out_scalars, &out_scalar_cnt,
        out_buf, &out_size);
    printf("  scalar+output:     0x%x (%s) out_scalars=%u out_struct=%zu\n",
           kr, kr_name(kr), out_scalar_cnt, out_size);

    // Test 5: Two scalars
    uint64_t s2[2] = { g_surface_id, 0 };
    kr = IOConnectCallMethod(g_conn, sel,
        s2, 2, NULL, 0, NULL, NULL, NULL, NULL);
    printf("  2-scalars:         0x%x (%s)\n", kr, kr_name(kr));
}

int main(void) {
    if (setup() < 0) return 1;

    const char *method_names[] = {
        "create_surface",        // 0
        "release_surface",       // 1
        "lookup_surface",        // 2
        "lock",                  // 3
        "unlock",                // 4
        "get_base_addr",         // 5
        "set_value",             // 6
        "copy_value",            // 7  (sometimes)
        "get_property_count",    // 8  (sometimes)
        "copy_value_v2",         // 9
        "remove_value",          // 10
        "remove_all_values",     // 11
        "set_dirty_rect",        // 12
        "get_property_max",      // 13
        "increment_use_count",   // 14
        "decrement_use_count",   // 15
        "set_global_value",      // 16
        "copy_global_value",     // 17
        "remove_global_value",   // 18
        "get_surface_count",     // 19
        "unknown_20",            // 20
        "unknown_21",            // 21
        "unknown_22",            // 22
        "unknown_23",            // 23
        "unknown_24",            // 24
        "unknown_25",            // 25
        "unknown_26",            // 26
        "unknown_27",            // 27
        "unknown_28",            // 28
        "unknown_29",            // 29
        "unknown_30",            // 30
        "unknown_31",            // 31
    };

    for (uint32_t i = 0; i < 32; i++) {
        probe_selector(i, method_names[i]);
    }

    // Detailed test of set_value (selector 6) — the serialization target
    printf("\n\n========== DETAILED set_value (selector 6) TESTS ==========\n");

    // Valid serialized dict: {key: 42}
    uint8_t set_val_input[] = {
        0xD3, 0x00, 0x00, 0x00,       // binary signature
        0x01, 0x00, 0x00, 0x01,       // dict(1)
        0x04, 0x00, 0x00, 0x08,       // symbol(4) = "key\0"
        'k', 'e', 'y', 0x00,
        0x40, 0x00, 0x00, 0x84,       // number(64) + end
        0x2A, 0x00, 0x00, 0x00,       // value = 42
        0x00, 0x00, 0x00, 0x00,
    };
    uint64_t scalars[1] = { g_surface_id };
    kern_return_t kr = IOConnectCallMethod(g_conn, 6,
        scalars, 1, set_val_input, sizeof(set_val_input),
        NULL, NULL, NULL, NULL);
    printf("  set_value valid dict: 0x%x (%s)\n", kr, kr_name(kr));

    // Try copy_value (selector 9) to read it back
    uint8_t copy_input[] = {
        0xD3, 0x00, 0x00, 0x00,
        0x04, 0x00, 0x00, 0x08,       // symbol(4) = "key\0"
        'k', 'e', 'y', 0x00,
    };
    uint8_t copy_output[4096];
    size_t copy_out_size = sizeof(copy_output);
    kr = IOConnectCallMethod(g_conn, 9,
        scalars, 1, copy_input, sizeof(copy_input),
        NULL, NULL, copy_output, &copy_out_size);
    printf("  copy_value 'key': 0x%x (%s) out_size=%zu\n", kr, kr_name(kr), copy_out_size);
    if (kr == KERN_SUCCESS && copy_out_size > 0) {
        printf("  output hex: ");
        for (size_t i = 0; i < copy_out_size && i < 64; i++) {
            printf("%02x ", copy_output[i]);
        }
        printf("\n");
    }

    // Truncated input (should fail gracefully)
    uint8_t trunc[] = { 0xD3, 0x00, 0x00, 0x00, 0x01 };
    kr = IOConnectCallMethod(g_conn, 6,
        scalars, 1, trunc, sizeof(trunc),
        NULL, NULL, NULL, NULL);
    printf("  set_value truncated: 0x%x (%s)\n", kr, kr_name(kr));

    // Invalid signature
    uint8_t bad_sig[] = { 0xAA, 0xBB, 0xCC, 0xDD, 0x01, 0x00, 0x00, 0x01 };
    kr = IOConnectCallMethod(g_conn, 6,
        scalars, 1, bad_sig, sizeof(bad_sig),
        NULL, NULL, NULL, NULL);
    printf("  set_value bad sig: 0x%x (%s)\n", kr, kr_name(kr));

    // Test global value methods (selectors 16-18)
    printf("\n=== Global value methods ===\n");
    kr = IOConnectCallMethod(g_conn, 16,
        NULL, 0, set_val_input, sizeof(set_val_input),
        NULL, NULL, NULL, NULL);
    printf("  set_global_value: 0x%x (%s)\n", kr, kr_name(kr));

    printf("\n[+] Probe complete\n");
    return 0;
}
