// White-box fuzzer for IOCFUnserialize — compiles the actual Apple parser
// source (IOCFUnserialize.tab.c) with full sanitizer instrumentation.
// This gives us real coverage into the XML/plist parser code paths.
//
// Build:
//   /opt/homebrew/opt/llvm/bin/clang -g -O1 -fsanitize=fuzzer,address,undefined \
//     -framework CoreFoundation \
//     -I/tmp/IOKitUser \
//     -DIOCFUNSERIALIZE_STANDALONE \
//     -o iocf_unserialize_whitebox \
//     iocf_unserialize_whitebox.c /tmp/IOKitUser/IOCFUnserialize.tab.c

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <CoreFoundation/CoreFoundation.h>

// Declare the function we're fuzzing — from IOCFUnserialize.tab.c
extern CFTypeRef IOCFUnserialize(const char *buffer,
                                  CFAllocatorRef allocator,
                                  CFOptionFlags options,
                                  CFStringRef *errorString);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0 || size > 65536) return 0;

    // Null-terminate the input since IOCFUnserialize expects a C string
    char *buf = (char *)malloc(size + 1);
    if (!buf) return 0;
    memcpy(buf, data, size);
    buf[size] = '\0';

    CFStringRef errorString = NULL;
    CFTypeRef result = IOCFUnserialize(buf, kCFAllocatorDefault, 0, &errorString);

    if (result) CFRelease(result);
    if (errorString) CFRelease(errorString);
    free(buf);

    return 0;
}
