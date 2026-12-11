// IOSurface method probe v2 — use the framework's own functions to understand
// the correct dispatch format, then try raw IOKit with matching shapes.
//
// Build: clang -g -O0 -framework IOKit -framework IOSurface \
//        -framework CoreFoundation -o iosurface_method_probe_v2 iosurface_method_probe_v2.c
// Run:   ./iosurface_method_probe_v2

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <mach/mach.h>
#include <IOKit/IOKitLib.h>
#include <IOSurface/IOSurface.h>
#include <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#include <mach/mach_time.h>

static void print_cf(CFTypeRef ref) {
    if (!ref) { printf("(null)"); return; }
    CFStringRef desc = CFCopyDescription(ref);
    char buf[1024];
    CFStringGetCString(desc, buf, sizeof(buf), kCFStringEncodingUTF8);
    printf("%s", buf);
    CFRelease(desc);
}

int main(void) {
    // Create an IOSurface via the framework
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
        return 1;
    }

    uint32_t sid = IOSurfaceGetID(surface);
    printf("[+] Created IOSurface ID=%u\n", sid);

    // === Test 1: Use framework set_value / copy_value ===
    printf("\n=== Framework set_value / copy_value ===\n");

    CFNumberRef num42 = CFNumberCreate(NULL, kCFNumberIntType, &(int){42});
    IOSurfaceSetValue(surface, CFSTR("test_key"), num42);
    printf("[+] IOSurfaceSetValue(surface, 'test_key', 42)\n");

    CFTypeRef val = IOSurfaceCopyValue(surface, CFSTR("test_key"));
    if (val) {
        printf("[+] IOSurfaceCopyValue returned: ");
        print_cf(val);
        printf("\n");
        CFRelease(val);
    } else {
        printf("[-] IOSurfaceCopyValue returned NULL\n");
    }
    CFRelease(num42);

    // === Test 2: Set various types ===
    printf("\n=== Setting various value types ===\n");

    // String value
    IOSurfaceSetValue(surface, CFSTR("str_key"), CFSTR("hello world"));
    val = IOSurfaceCopyValue(surface, CFSTR("str_key"));
    printf("  str_key: "); print_cf(val); printf("\n");
    if (val) CFRelease(val);

    // Data value
    uint8_t raw[] = {0xDE, 0xAD, 0xBE, 0xEF};
    CFDataRef data = CFDataCreate(NULL, raw, sizeof(raw));
    IOSurfaceSetValue(surface, CFSTR("data_key"), data);
    val = IOSurfaceCopyValue(surface, CFSTR("data_key"));
    printf("  data_key: "); print_cf(val); printf("\n");
    if (val) CFRelease(val);
    CFRelease(data);

    // Boolean value
    IOSurfaceSetValue(surface, CFSTR("bool_key"), kCFBooleanTrue);
    val = IOSurfaceCopyValue(surface, CFSTR("bool_key"));
    printf("  bool_key: "); print_cf(val); printf("\n");
    if (val) CFRelease(val);

    // Nested dict value
    CFMutableDictionaryRef inner = CFDictionaryCreateMutable(
        kCFAllocatorDefault, 0,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(inner, CFSTR("nested"), CFSTR("value"));
    IOSurfaceSetValue(surface, CFSTR("dict_key"), inner);
    val = IOSurfaceCopyValue(surface, CFSTR("dict_key"));
    printf("  dict_key: "); print_cf(val); printf("\n");
    if (val) CFRelease(val);
    CFRelease(inner);

    // Array value
    CFMutableArrayRef arr = CFArrayCreateMutable(kCFAllocatorDefault, 0, &kCFTypeArrayCallBacks);
    CFArrayAppendValue(arr, CFSTR("item1"));
    CFArrayAppendValue(arr, CFSTR("item2"));
    IOSurfaceSetValue(surface, CFSTR("arr_key"), arr);
    val = IOSurfaceCopyValue(surface, CFSTR("arr_key"));
    printf("  arr_key: "); print_cf(val); printf("\n");
    if (val) CFRelease(val);
    CFRelease(arr);

    // === Test 3: Remove and copy all values ===
    printf("\n=== All values ===\n");
    IOSurfaceRemoveValue(surface, CFSTR("str_key"));
    printf("[+] Removed str_key\n");

    // IOSurfaceRemoveAllValues if available
    IOSurfaceRemoveAllValues(surface);
    printf("[+] Removed all values\n");

    // Set values again after clearing
    IOSurfaceSetValue(surface, CFSTR("after_clear"), CFSTR("works"));
    val = IOSurfaceCopyValue(surface, CFSTR("after_clear"));
    printf("  after_clear: "); print_cf(val); printf("\n");
    if (val) CFRelease(val);

    // === Test 4: Try to understand the IOKit connection ===
    printf("\n=== IOKit connection analysis ===\n");

    io_service_t service = IOServiceGetMatchingService(
        kIOMainPortDefault,
        IOServiceMatching("IOSurfaceRoot"));
    printf("  IOSurfaceRoot service: %u\n", service);

    if (service) {
        // Try different user client types
        for (uint32_t uctype = 0; uctype < 5; uctype++) {
            io_connect_t conn = 0;
            kern_return_t kr = IOServiceOpen(service, mach_task_self(), uctype, &conn);
            printf("  IOServiceOpen(type=%u): 0x%x conn=%u\n", uctype, kr, conn);

            if (kr == KERN_SUCCESS && conn) {
                // Try the ASYNC method path (used by modern IOSurface)
                // IOConnectCallAsyncMethod with different scalar counts
                for (int nscalar = 0; nscalar <= 3; nscalar++) {
                    uint64_t scalars[4] = { sid, 0, 0, 0 };
                    uint8_t struct_in[8] = { 0xD3, 0, 0, 0, 0x0b, 0, 0, 0x81 };
                    kern_return_t kr2 = IOConnectCallMethod(conn, 6,
                        scalars, nscalar,
                        struct_in, 8,
                        NULL, NULL, NULL, NULL);
                    printf("    sel=6 nscalar=%d: 0x%x\n", nscalar, kr2);
                }

                // Try struct-only (no scalars)
                uint8_t struct_only[32];
                memset(struct_only, 0, sizeof(struct_only));
                // Pack surface_id into the struct itself
                uint32_t sid32 = sid;
                memcpy(struct_only, &sid32, 4);
                struct_only[4] = 0xD3; // binary sig
                struct_only[5] = 0;
                struct_only[6] = 0;
                struct_only[7] = 0;
                struct_only[8] = 0x0b; // boolean
                struct_only[9] = 0;
                struct_only[10] = 0;
                struct_only[11] = 0x81; // end
                kern_return_t kr3 = IOConnectCallMethod(conn, 6,
                    NULL, 0,
                    struct_only, 12,
                    NULL, NULL, NULL, NULL);
                printf("    sel=6 struct-only(sid+binary): 0x%x\n", kr3);

                // Try with structure output
                uint8_t out[4096];
                size_t outSize = sizeof(out);
                uint64_t s_out[4] = { sid, 0, 0, 0 };
                kern_return_t kr4 = IOConnectCallMethod(conn, 6,
                    s_out, 1,
                    struct_only + 4, 8,
                    NULL, NULL, out, &outSize);
                printf("    sel=6 scalar+struct+out: 0x%x outSize=%zu\n", kr4, outSize);

                IOServiceClose(conn);
            }
        }
        IOObjectRelease(service);
    }

    // === Test 5: Inspect the IOSurface framework's internal connection ===
    printf("\n=== IOSurface internal inspection ===\n");

    // The IOSurface framework stores its connection internally.
    // On modern macOS it uses IOSurfaceClient which wraps an IOKit connection.
    // Let's check the IOSurfaceGetPropertyMaximum to see if it's using kernel at all.
    size_t maxProps = IOSurfaceGetPropertyMaximum(CFSTR("IOSurfaceWidth"));
    printf("  PropertyMaximum(IOSurfaceWidth): %zu\n", maxProps);

    // Check if set_value actually uses IOKit or is in-process
    printf("\n=== Timing test (kernel vs userspace) ===\n");
    uint64_t start, end;
    // Set 1000 values and time it
    start = mach_absolute_time();
    for (int i = 0; i < 1000; i++) {
        char key[32];
        snprintf(key, sizeof(key), "bench_%d", i);
        CFStringRef ks = CFStringCreateWithCString(NULL, key, kCFStringEncodingASCII);
        CFNumberRef v = CFNumberCreate(NULL, kCFNumberIntType, &i);
        IOSurfaceSetValue(surface, ks, v);
        CFRelease(ks);
        CFRelease(v);
    }
    end = mach_absolute_time();
    printf("  1000 set_value calls: %llu ticks (~%llu ns each)\n",
           end - start, (end - start) / 1000);

    // If < 100ns each, it's likely in-process, not kernel
    // If > 1us each, it's definitely kernel

    IOSurfaceRemoveAllValues(surface);

    printf("\n[+] Probe complete\n");
    CFRelease(surface);
    return 0;
}
