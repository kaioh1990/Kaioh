#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
#include <CoreFoundation/CoreFoundation.h>

extern CFTypeRef IOCFUnserialize(const char *buffer, CFAllocatorRef allocator,
                                  CFOptionFlags options, CFStringRef *errorString);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0 || size > 65536) return 0;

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
