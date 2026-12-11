/*
 * iosurface_value_fuzz.c — structure-aware fuzzer for IOSurface value path
 *
 * Targets selectors 9 (set_value), 10 (get_value), 11 (remove_value),
 * 26 (get_data_value) with correctly formatted IOSurfaceValueArgs headers.
 *
 * From kernel disassembly of IOSurfaceRootUserClient::set_value:
 *   - IOSurfaceValueArgs starts with uint32_t surface_id at offset 0
 *   - Serialized data begins at offset 0xc (12 bytes into the struct)
 *   - Total struct size = 12 + serialized_data_len
 *   - The kernel calls OSUnserializeXML on the serialized portion
 *   - Then walks the resulting OSDictionary to set properties
 *
 * IOSurfaceValueArgs layout (reverse-engineered):
 *   +0x00: uint32_t surface_id
 *   +0x04: uint32_t key_offset_or_flags (purpose varies by selector)
 *   +0x08: uint32_t value_offset_or_len
 *   +0x0c: ... serialized XML/binary data ...
 *
 * Build (requires Homebrew LLVM):
 *   /opt/homebrew/opt/llvm/bin/clang -g -O1 \
 *       -fsanitize=fuzzer,address,undefined \
 *       -framework IOKit -framework CoreFoundation \
 *       -framework IOSurface \
 *       -o iosurface_value_fuzz iosurface_value_fuzz.c
 *
 * Run:
 *   mkdir -p corpus_value seeds_value
 *   ./iosurface_value_fuzz corpus_value seeds_value \
 *       -max_len=16384 -jobs=4 -workers=4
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

    io_service_t svc = IOServiceGetMatchingService(
        kIOMainPortDefault, IOServiceMatching("IOSurfaceRoot"));
    if (!svc) { fprintf(stderr, "FATAL: no IOSurfaceRoot\n"); _exit(1); }
    kern_return_t kr = IOServiceOpen(svc, mach_task_self(), 0, &g_conn);
    IOObjectRelease(svc);
    if (kr != KERN_SUCCESS) {
        fprintf(stderr, "FATAL: IOServiceOpen: 0x%x\n", kr);
        _exit(1);
    }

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
        fprintf(stderr, "[fuzz] IOSurface ID=%u\n", g_surface_id);
    } else {
        g_surface_id = 1;
    }
    fprintf(stderr, "[fuzz] conn=0x%x ready\n", g_conn);
}

/*
 * Wire format from fuzzer:
 *   [0]     selector choice (0-3 → sel 9,10,11,26)
 *   [1]     format: 0=raw XML, 1=dict-wrapped XML, 2=key-value XML,
 *           3=nested dict, 4=array XML, 5=data blob, 6=bplist, 7=raw bytes
 *   [2]     flags byte (used for key_offset_or_flags field)
 *   [3]     value_len byte (used for value_offset_or_len field)
 *   [4..]   payload
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    ensure_init();
    if (size < 5) return 0;

    static const uint32_t sels[] = {9, 10, 11, 26};
    uint32_t selector = sels[data[0] % 4];
    uint8_t format = data[1] % 8;
    uint32_t flags = data[2];
    uint32_t vlen = data[3];

    const uint8_t *payload = data + 4;
    size_t payload_len = size - 4;

    /* Build the struct input: IOSurfaceValueArgs header + serialized data */
    uint8_t buf[16384];
    size_t total = 0;

    /* Header: surface_id + flags + value_len = 12 bytes */
    uint32_t hdr[3];
    hdr[0] = g_surface_id;
    hdr[1] = flags;
    hdr[2] = vlen;
    memcpy(buf, hdr, 12);
    total = 12;

    size_t room = sizeof(buf) - total;

    switch (format) {
    case 0: {
        /* Raw fuzzer bytes as serialized XML — the simplest path */
        size_t n = payload_len < room ? payload_len : room;
        memcpy(buf + total, payload, n);
        total += n;
        break;
    }

    case 1: {
        /* Wrap in <dict>...</dict> — valid XML container */
        const char *pre = "<plist version=\"1.0\"><dict>";
        const char *suf = "</dict></plist>";
        size_t plen = strlen(pre), slen = strlen(suf);
        if (plen + slen >= room) break;
        size_t n = payload_len;
        if (n > room - plen - slen) n = room - plen - slen;
        memcpy(buf + total, pre, plen);
        memcpy(buf + total + plen, payload, n);
        memcpy(buf + total + plen + n, suf, slen);
        total += plen + n + slen;
        break;
    }

    case 2: {
        /* Key-value XML with fuzzer-controlled key name and value type */
        char xml[8192];
        /* Use first few payload bytes to pick key name and value type */
        if (payload_len < 2) break;
        static const char *key_names[] = {
            "IOSurfaceAllocSize", "IOSurfaceWidth", "IOSurfaceHeight",
            "IOSurfaceBytesPerRow", "IOSurfacePixelFormat",
            "IOSurfaceBytesPerElement", "IOSurfaceElementWidth",
            "IOSurfaceElementHeight", "IOSurfaceOffset",
            "IOSurfacePlaneInfo", "IOSurfacePlaneWidth",
            "IOSurfacePlaneHeight", "IOSurfacePlaneBytesPerRow",
            "IOSurfacePlaneOffset", "IOSurfacePlaneSize",
            "IOSurfacePlaneBase", "IOSurfacePlaneBytesPerElement",
            "IOSurfacePlaneElementWidth", "IOSurfacePlaneElementHeight",
            "IOSurfaceCacheMode", "IOSurfaceIsGlobal",
            "AAAA", "BBBBBBBB",
            /* Interesting edge cases */
            "", "A", "\xff\xff\xff\xff",
        };
        const char *key = key_names[payload[0] % 25];
        uint8_t vtype = payload[1] % 6;

        int len = 0;
        switch (vtype) {
        case 0: /* integer */
            {
                uint32_t ival = payload[2];
                if (payload_len > 5) {
                    memcpy(&ival, payload + 2, sizeof(ival));
                }
                len = snprintf(xml, sizeof(xml),
                    "<plist version=\"1.0\"><dict>"
                    "<key>%s</key><integer>%u</integer>"
                    "</dict></plist>", key, ival);
            }
            break;
        case 1: /* string */
            len = snprintf(xml, sizeof(xml),
                "<plist version=\"1.0\"><dict>"
                "<key>%s</key><string>", key);
            if (len > 0 && (size_t)len < sizeof(xml) - 30 && payload_len > 2) {
                size_t n = payload_len - 2;
                if (n > sizeof(xml) - len - 30) n = sizeof(xml) - len - 30;
                memcpy(xml + len, payload + 2, n);
                len += n;
                int r = snprintf(xml + len, sizeof(xml) - len,
                    "</string></dict></plist>");
                if (r > 0) len += r;
            }
            break;
        case 2: /* data (base64) */
            len = snprintf(xml, sizeof(xml),
                "<plist version=\"1.0\"><dict>"
                "<key>%s</key><data>AAAA</data>"
                "</dict></plist>", key);
            break;
        case 3: /* boolean */
            len = snprintf(xml, sizeof(xml),
                "<plist version=\"1.0\"><dict>"
                "<key>%s</key><%s/>"
                "</dict></plist>",
                key, (payload[2] & 1) ? "true" : "false");
            break;
        case 4: /* array of integers */
            len = snprintf(xml, sizeof(xml),
                "<plist version=\"1.0\"><dict>"
                "<key>%s</key><array>"
                "<integer>%u</integer>"
                "<integer>%u</integer>"
                "</array></dict></plist>",
                key, payload[2], payload_len > 3 ? payload[3] : 0);
            break;
        case 5: /* nested dict */
            len = snprintf(xml, sizeof(xml),
                "<plist version=\"1.0\"><dict>"
                "<key>%s</key><dict>"
                "<key>sub</key><integer>%u</integer>"
                "</dict></dict></plist>",
                key, payload[2]);
            break;
        }
        if (len > 0 && (size_t)len <= room) {
            memcpy(buf + total, xml, len);
            total += len;
        }
        break;
    }

    case 3: {
        /* Deeply nested dict — stress the type-walker's recursion */
        char xml[8192];
        int depth = (payload_len > 0 ? payload[0] % 32 : 4) + 1;
        int pos = 0;
        pos += snprintf(xml + pos, sizeof(xml) - pos,
            "<plist version=\"1.0\">");
        for (int i = 0; i < depth && pos < 7000; i++)
            pos += snprintf(xml + pos, sizeof(xml) - pos,
                "<dict><key>d%d</key>", i);
        pos += snprintf(xml + pos, sizeof(xml) - pos,
            "<integer>%u</integer>",
            payload_len > 1 ? payload[1] : 42);
        for (int i = 0; i < depth && pos < 8000; i++)
            pos += snprintf(xml + pos, sizeof(xml) - pos, "</dict>");
        pos += snprintf(xml + pos, sizeof(xml) - pos, "</plist>");
        if (pos > 0 && (size_t)pos <= room) {
            memcpy(buf + total, xml, pos);
            total += pos;
        }
        break;
    }

    case 4: {
        /* Array with many elements — stress array handling */
        char xml[8192];
        int count = (payload_len > 0 ? payload[0] % 64 : 8) + 1;
        int pos = 0;
        pos += snprintf(xml + pos, sizeof(xml) - pos,
            "<plist version=\"1.0\"><dict>"
            "<key>IOSurfacePlaneInfo</key><array>");
        for (int i = 0; i < count && pos < 7500; i++) {
            uint32_t v = ((size_t)(i + 1) < payload_len) ?
                payload[i + 1] : (uint32_t)i;
            pos += snprintf(xml + pos, sizeof(xml) - pos,
                "<integer>%u</integer>", v);
        }
        pos += snprintf(xml + pos, sizeof(xml) - pos,
            "</array></dict></plist>");
        if (pos > 0 && (size_t)pos <= room) {
            memcpy(buf + total, xml, pos);
            total += pos;
        }
        break;
    }

    case 5: {
        /* Large data blob — stress data handling, potential OOB */
        char xml[8192];
        int pos = snprintf(xml, sizeof(xml),
            "<plist version=\"1.0\"><dict>"
            "<key>IOSurfaceAllocSize</key>"
            "<data>");
        /* Fill with the fuzzer's raw bytes as base64-ish content */
        size_t n = payload_len;
        if (n > 4000) n = 4000;
        memcpy(xml + pos, payload, n);
        pos += n;
        pos += snprintf(xml + pos, sizeof(xml) - pos,
            "</data></dict></plist>");
        if (pos > 0 && (size_t)pos <= room) {
            memcpy(buf + total, xml, pos);
            total += pos;
        }
        break;
    }

    case 6: {
        /* Binary plist header + fuzzed bytes */
        const char *hdr = "bplist00";
        memcpy(buf + total, hdr, 8);
        size_t n = payload_len < (room - 8) ? payload_len : (room - 8);
        memcpy(buf + total + 8, payload, n);
        total += 8 + n;
        break;
    }

    case 7: {
        /* Raw bytes with no wrapping — fuzz the deserializer directly */
        size_t n = payload_len < room ? payload_len : room;
        memcpy(buf + total, payload, n);
        total += n;
        break;
    }
    }

    if (total <= 12) return 0;

    /* Fire at the kernel */
    uint8_t out_buf[4096] = {0};
    size_t out_size = sizeof(out_buf);
    uint32_t out_cnt = 0;

    IOConnectCallMethod(g_conn, selector,
        NULL, 0,
        buf, total,
        NULL, &out_cnt,
        out_buf, &out_size);

    return 0;
}
