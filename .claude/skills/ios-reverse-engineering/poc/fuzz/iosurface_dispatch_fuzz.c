// IOSurface external method dispatch fuzzer
// Fuzzes the REAL IOSurface set_value/get_value path in the kernel via IOKit
// This tests the entire chain: dispatch -> OSUnserializeBinary -> property handling
//
// Build on macOS:
//   clang -g -O1 -fsanitize=fuzzer -framework IOKit -framework IOSurface \
//         -framework CoreFoundation -o iosurface_dispatch_fuzz iosurface_dispatch_fuzz.c
//
// Run: ./iosurface_dispatch_fuzz corpus_iosurface -fork=2 -max_len=16384 -timeout=5
//
// CAUTION: This calls real kernel methods. Run on a TEST machine only.
// A malformed input can panic the kernel.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <mach/mach.h>
#include <IOKit/IOKitLib.h>
#include <IOSurface/IOSurface.h>

// IOSurfaceRootUserClient external method selectors (from public RE)
enum {
    kIOSurfaceMethodCreateSurface   = 0,
    kIOSurfaceMethodReleaseSurface  = 1,
    kIOSurfaceMethodLookupSurface   = 2,
    kIOSurfaceMethodLock            = 3,
    kIOSurfaceMethodUnlock          = 4,
    kIOSurfaceMethodGetBaseAddr     = 5,
    kIOSurfaceMethodSetValue        = 6,  // <-- PRIMARY TARGET: calls OSUnserializeBinary
    kIOSurfaceMethodCopyValue       = 9,  // Uses serialized format for output
    kIOSurfaceMethodRemoveValue     = 10,
    kIOSurfaceMethodRemoveAllValues = 11,
    kIOSurfaceMethodGetPropertyMax  = 13,
};

static io_connect_t g_conn = 0;
static uint32_t g_surface_id = 0;

static int setup_iosurface(void) {
    // Create an IOSurface to operate on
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

    // Get a connection to IOSurfaceRoot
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

    fprintf(stderr, "[+] IOSurface setup: conn=%u surface_id=%u\n", g_conn, g_surface_id);
    return 0;
}

// Call IOSurface set_value with fuzzed serialized data
static int fuzz_set_value(const uint8_t *data, size_t size) {
    if (!g_conn || !g_surface_id) return -1;

    // set_value: selector 6
    // Input: scalar[0] = surface_id, structureInput = serialized property data
    uint64_t scalars[1] = { g_surface_id };

    kern_return_t kr = IOConnectCallMethod(
        g_conn,
        kIOSurfaceMethodSetValue,
        scalars, 1,            // scalarInput, scalarInputCnt
        data, size,            // structureInput, structureInputSize
        NULL, NULL,            // scalarOutput, scalarOutputCnt
        NULL, NULL);           // structureOutput, structureOutputSize

    // We don't care about the return value — we care about not panicking
    (void)kr;
    return 0;
}

// Call IOSurface remove_all_values to clean up between iterations
static void cleanup_values(void) {
    if (!g_conn || !g_surface_id) return;

    uint64_t scalars[1] = { g_surface_id };
    IOConnectCallMethod(
        g_conn,
        kIOSurfaceMethodRemoveAllValues,
        scalars, 1,
        NULL, 0,
        NULL, NULL,
        NULL, NULL);
}

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static int initialized = 0;
    if (!initialized) {
        if (setup_iosurface() < 0) {
            fprintf(stderr, "IOSurface setup failed, cannot fuzz\n");
            _exit(1);
        }
        initialized = 1;
    }

    if (size < 8) return 0;

    // The input should be valid-ish OSSerializeBinary format
    // (our custom mutator in the structured fuzzer generates these)
    fuzz_set_value(data, size);

    // Clean up properties every 100 iterations to prevent memory buildup
    static int iter = 0;
    if (++iter % 100 == 0) {
        cleanup_values();
    }

    return 0;
}
