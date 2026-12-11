/*
 * osunserialize_fuzz.c — coverage-guided fuzzer for IOKit serialization
 *
 * Warm-up target: IOCFUnserialize is the userspace mirror of
 * OSUnserializeXML — the front gate every serialized property dict
 * goes through before reaching IOSurface's set_value/get_value logic.
 * It's nearly standalone, lives in IOKit.framework, and historically
 * where many of the real bugs have lived.
 *
 * Also targets CFPropertyListCreateWithData (the binary plist path)
 * since IOSurface external methods accept both XML and binary plist
 * serialized dictionaries.
 *
 * Build (requires Homebrew LLVM with libFuzzer):
 *   /opt/homebrew/opt/llvm/bin/clang -g -O1 \
 *       -fsanitize=fuzzer,address,undefined \
 *       -framework IOKit -framework CoreFoundation \
 *       -o osunserialize_fuzz osunserialize_fuzz.c
 *
 * Run:
 *   mkdir -p corpus_osunserialize seeds_osunserialize
 *   ./osunserialize_fuzz corpus_osunserialize seeds_osunserialize \
 *       -max_len=8192 -jobs=4 -workers=4
 */

#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/IOCFUnserialize.h>
#include <IOKit/IOCFSerialize.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) return 0;

    /*
     * Byte 0 selects the deserializer path:
     *   0 = IOCFUnserialize (XML plist / IOKit XML)
     *   1 = CFPropertyListCreateWithData (binary plist)
     *   2 = IOCFUnserialize with allocator variations
     *   3 = CFPropertyListCreateWithData with mutability options
     */
    uint8_t path = data[0] % 4;
    const uint8_t *payload = data + 1;
    size_t payload_len = size - 1;

    switch (path) {
    case 0: {
        /* IOCFUnserialize — the XML/IOKit serialization parser.
         * This is the userspace equivalent of OSUnserializeXML.
         * Needs a NUL-terminated string. */
        char *xml = (char *)malloc(payload_len + 1);
        if (!xml) return 0;
        memcpy(xml, payload, payload_len);
        xml[payload_len] = '\0';

        CFStringRef err = NULL;
        CFTypeRef obj = IOCFUnserialize(xml, kCFAllocatorDefault, 0, &err);
        if (obj) CFRelease(obj);
        if (err) CFRelease(err);
        free(xml);
        break;
    }

    case 1: {
        /* CFPropertyListCreateWithData — binary plist path.
         * IOSurface external methods often take binary plists. */
        CFDataRef cfdata = CFDataCreateWithBytesNoCopy(
            NULL, payload, payload_len, kCFAllocatorNull);
        if (!cfdata) return 0;

        CFErrorRef err = NULL;
        CFPropertyListRef plist = CFPropertyListCreateWithData(
            NULL, cfdata, kCFPropertyListImmutable, NULL, &err);
        if (plist) CFRelease(plist);
        if (err) CFRelease(err);
        CFRelease(cfdata);
        break;
    }

    case 2: {
        /* IOCFUnserialize with kCFAllocatorMalloc — different allocator
         * can trigger different code paths in the type walker. */
        char *xml = (char *)malloc(payload_len + 1);
        if (!xml) return 0;
        memcpy(xml, payload, payload_len);
        xml[payload_len] = '\0';

        CFStringRef err = NULL;
        CFTypeRef obj = IOCFUnserialize(xml, kCFAllocatorMalloc, 0, &err);
        if (obj) CFRelease(obj);
        if (err) CFRelease(err);
        free(xml);
        break;
    }

    case 3: {
        /* CFPropertyListCreateWithData with mutable containers.
         * Exercises different allocation and copying paths. */
        CFDataRef cfdata = CFDataCreateWithBytesNoCopy(
            NULL, payload, payload_len, kCFAllocatorNull);
        if (!cfdata) return 0;

        CFErrorRef err = NULL;
        CFPropertyListRef plist = CFPropertyListCreateWithData(
            NULL, cfdata, kCFPropertyListMutableContainersAndLeaves,
            NULL, &err);
        if (plist) CFRelease(plist);
        if (err) CFRelease(err);
        CFRelease(cfdata);
        break;
    }
    }

    return 0;
}
