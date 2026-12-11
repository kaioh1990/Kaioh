/*
 * iokit_unserialize_deep_fuzz.c — Deep fuzzer for IOKit serialization parsers
 *
 * This targets the ACTUAL IOKit deserialization code that runs inside the
 * kernel when processing IOSurface property dicts. Unlike our black-box
 * IOConnectCallMethod fuzzers, this exercises the real parser code with
 * full ASan/UBSan/coverage instrumentation.
 *
 * macOS ships IOCFUnserialize in the IOKit framework, which is the same
 * parser the kernel uses (IOCFUnserialize -> OSUnserializeXML path).
 * We can fuzz it directly in userspace with full sanitizer coverage.
 *
 * We also fuzz IOCFSerialize -> IOCFUnserialize roundtrips to find
 * inconsistencies and state corruption.
 *
 * Build:
 *   /opt/homebrew/opt/llvm/bin/clang -g -O1 \
 *       -fsanitize=fuzzer,address,undefined \
 *       -framework IOKit -framework CoreFoundation \
 *       -o iokit_unserialize_deep_fuzz iokit_unserialize_deep_fuzz.c
 */

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOCFUnserialize.h>
#include <IOKit/IOCFSerialize.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) return 0;

    uint8_t mode = data[0];
    const uint8_t *payload = data + 1;
    size_t payload_len = size - 1;

    switch (mode & 0x7) {
    case 0: {
        /* Raw XML unserialize — the main target */
        char *xml = malloc(payload_len + 1);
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
        /* Binary plist-style unserialize */
        char *xml = malloc(payload_len + 1);
        if (!xml) return 0;
        memcpy(xml, payload, payload_len);
        xml[payload_len] = '\0';

        CFStringRef err = NULL;
        CFTypeRef obj = IOCFUnserialize(xml, kCFAllocatorDefault, 0, &err);
        if (obj) {
            /* Roundtrip: serialize back and unserialize again */
            CFDataRef serialized = IOCFSerialize(obj, 0);
            if (serialized) {
                const uint8_t *bytes = CFDataGetBytePtr(serialized);
                CFIndex len = CFDataGetLength(serialized);
                char *reser = malloc((size_t)len + 1);
                if (reser) {
                    memcpy(reser, bytes, (size_t)len);
                    reser[len] = '\0';
                    CFStringRef err2 = NULL;
                    CFTypeRef obj2 = IOCFUnserialize(reser, kCFAllocatorDefault, 0, &err2);
                    if (obj2) CFRelease(obj2);
                    if (err2) CFRelease(err2);
                    free(reser);
                }
                CFRelease(serialized);
            }
            CFRelease(obj);
        }
        if (err) CFRelease(err);
        free(xml);
        break;
    }

    case 2: {
        /* Plist XML with IOSurface-specific wrapping */
        char buf[8192];
        int n = snprintf(buf, sizeof(buf),
            "<plist version=\"1.0\"><dict>"
            "<key>IOSurfaceAllocSize</key><integer>%u</integer>"
            "<key>IOSurfaceWidth</key><integer>%u</integer>"
            "<key>IOSurfaceHeight</key><integer>%u</integer>"
            "<key>IOSurfacePixelFormat</key>",
            payload_len > 4 ? *(uint32_t *)&payload[0] : 1024,
            payload_len > 8 ? *(uint32_t *)&payload[4] : 64,
            payload_len > 12 ? *(uint32_t *)&payload[8] : 64);

        if (n > 0 && (size_t)n < sizeof(buf) - 200) {
            /* Add fuzzed value types */
            size_t off = 12 < payload_len ? 12 : 0;
            if (off < payload_len) {
                uint8_t vtype = payload[off] & 0x3;
                off++;
                switch (vtype) {
                case 0:
                    n += snprintf(buf + n, sizeof(buf) - (size_t)n,
                        "<integer>%u</integer>",
                        off + 4 <= payload_len ? *(uint32_t *)&payload[off] : 0);
                    break;
                case 1:
                    n += snprintf(buf + n, sizeof(buf) - (size_t)n,
                        "<string>");
                    {
                        size_t slen = payload_len - off;
                        if (slen > 200) slen = 200;
                        for (size_t i = 0; i < slen; i++) {
                            uint8_t c = payload[off + i];
                            if (c == '<') { buf[n++] = '&'; buf[n++] = 'l'; buf[n++] = 't'; buf[n++] = ';'; }
                            else if (c == '&') { buf[n++] = '&'; buf[n++] = 'a'; buf[n++] = 'm'; buf[n++] = 'p'; buf[n++] = ';'; }
                            else if (c >= 0x20 && c < 0x7f) buf[n++] = (char)c;
                            if ((size_t)n >= sizeof(buf) - 100) break;
                        }
                    }
                    n += snprintf(buf + n, sizeof(buf) - (size_t)n, "</string>");
                    break;
                case 2:
                    n += snprintf(buf + n, sizeof(buf) - (size_t)n,
                        "<data>");
                    {
                        static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
                        size_t slen = payload_len - off;
                        if (slen > 300) slen = 300;
                        for (size_t i = 0; i + 2 < slen && (size_t)n < sizeof(buf) - 100; i += 3) {
                            uint32_t v = ((uint32_t)payload[off+i] << 16) |
                                        ((uint32_t)payload[off+i+1] << 8) |
                                         (uint32_t)payload[off+i+2];
                            buf[n++] = b64[(v >> 18) & 0x3f];
                            buf[n++] = b64[(v >> 12) & 0x3f];
                            buf[n++] = b64[(v >> 6) & 0x3f];
                            buf[n++] = b64[v & 0x3f];
                        }
                    }
                    n += snprintf(buf + n, sizeof(buf) - (size_t)n, "</data>");
                    break;
                case 3:
                    n += snprintf(buf + n, sizeof(buf) - (size_t)n,
                        "<array><integer>42</integer><integer>%u</integer></array>",
                        off + 4 <= payload_len ? *(uint32_t *)&payload[off] : 0);
                    break;
                }
            }
            n += snprintf(buf + n, sizeof(buf) - (size_t)n,
                "</dict></plist>");

            CFStringRef err = NULL;
            CFTypeRef obj = IOCFUnserialize(buf, kCFAllocatorDefault, 0, &err);
            if (obj) CFRelease(obj);
            if (err) CFRelease(err);
        }
        break;
    }

    case 3: {
        /* Deeply nested structures — target stack/recursion bugs */
        char buf[16384];
        int n = 0;
        size_t depth = (payload_len > 0) ? (payload[0] % 128) + 1 : 16;
        if (depth > 500) depth = 500;

        for (size_t i = 0; i < depth && (size_t)n < sizeof(buf) - 200; i++) {
            n += snprintf(buf + n, sizeof(buf) - (size_t)n, "<dict><key>d%zu</key>", i);
        }
        n += snprintf(buf + n, sizeof(buf) - (size_t)n, "<integer>0</integer>");
        for (size_t i = 0; i < depth && (size_t)n < sizeof(buf) - 20; i++) {
            n += snprintf(buf + n, sizeof(buf) - (size_t)n, "</dict>");
        }

        CFStringRef err = NULL;
        CFTypeRef obj = IOCFUnserialize(buf, kCFAllocatorDefault, 0, &err);
        if (obj) CFRelease(obj);
        if (err) CFRelease(err);
        break;
    }

    case 4: {
        /* Malformed XML edge cases */
        char buf[4096];
        int n = 0;
        size_t poff = 0;

        /* Start with valid-looking plist header or not, based on fuzz */
        if (payload_len > 0 && (payload[0] & 1)) {
            n += snprintf(buf + n, sizeof(buf) - (size_t)n,
                "<?xml version=\"1.0\"?>"
                "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
                "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">");
            poff = 1;
        }

        /* Copy remaining payload as raw "XML" */
        size_t remain = payload_len - poff;
        if (remain > sizeof(buf) - (size_t)n - 1)
            remain = sizeof(buf) - (size_t)n - 1;
        if (remain > 0)
            memcpy(buf + n, payload + poff, remain);
        n += (int)remain;
        buf[n] = '\0';

        CFStringRef err = NULL;
        CFTypeRef obj = IOCFUnserialize(buf, kCFAllocatorDefault, 0, &err);
        if (obj) CFRelease(obj);
        if (err) CFRelease(err);
        break;
    }

    case 5: {
        /* Large integer edge cases */
        char buf[1024];
        uint64_t val = 0;
        if (payload_len >= 8) memcpy(&val, payload, 8);
        else if (payload_len > 0) memcpy(&val, payload, payload_len);

        snprintf(buf, sizeof(buf),
            "<dict><key>v</key><integer size=\"64\">%llu</integer></dict>",
            (unsigned long long)val);

        CFStringRef err = NULL;
        CFTypeRef obj = IOCFUnserialize(buf, kCFAllocatorDefault, 0, &err);
        if (obj) CFRelease(obj);
        if (err) CFRelease(err);

        /* Also try negative */
        snprintf(buf, sizeof(buf),
            "<dict><key>v</key><integer size=\"64\">-%llu</integer></dict>",
            (unsigned long long)val);
        obj = IOCFUnserialize(buf, kCFAllocatorDefault, 0, &err);
        if (obj) CFRelease(obj);
        if (err) CFRelease(err);
        break;
    }

    case 6: {
        /* Cross-reference / set / symlink abuse */
        char buf[4096];
        uint32_t id1 = 1, id2 = 2;
        if (payload_len >= 4) memcpy(&id1, payload, 4);
        if (payload_len >= 8) memcpy(&id2, payload + 4, 4);
        id1 = (id1 % 1000) + 1;
        id2 = (id2 % 1000) + 1;

        snprintf(buf, sizeof(buf),
            "<dict>"
            "<key>a</key><array ID=\"%u\"><integer>1</integer><integer>2</integer></array>"
            "<key>b</key><reference IDREF=\"%u\"/>"
            "<key>c</key><set><integer>3</integer><reference IDREF=\"%u\"/></set>"
            "</dict>",
            id1, id1, id2);

        CFStringRef err = NULL;
        CFTypeRef obj = IOCFUnserialize(buf, kCFAllocatorDefault, 0, &err);
        if (obj) CFRelease(obj);
        if (err) CFRelease(err);
        break;
    }

    case 7: {
        /* Raw bytes as-is — let the fuzzer be fully creative */
        char *xml = malloc(payload_len + 1);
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
    }

    return 0;
}
