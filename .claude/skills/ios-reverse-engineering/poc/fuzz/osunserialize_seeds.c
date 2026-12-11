/*
 * osunserialize_seeds.c — seed corpus for the serialization fuzzer
 *
 * Generates seeds that exercise known IOKit XML and binary plist
 * structures. The fuzzer mutates from these into the dark corners.
 *
 * Build:  clang -o osunserialize_seeds osunserialize_seeds.c
 * Run:    mkdir -p seeds_osunserialize && ./osunserialize_seeds seeds_osunserialize/
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void write_seed(const char *dir, const char *name,
                       uint8_t path_byte, const void *data, size_t len) {
    char fname[512];
    snprintf(fname, sizeof(fname), "%s/%s", dir, name);
    FILE *f = fopen(fname, "wb");
    if (!f) { perror(fname); return; }
    fwrite(&path_byte, 1, 1, f);
    fwrite(data, 1, len, f);
    fclose(f);
    printf("  %s (%zu bytes)\n", fname, len + 1);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <seeds_dir>\n", argv[0]);
        return 1;
    }
    const char *dir = argv[1];
    printf("Generating serialization fuzzer seeds...\n");

    /* Path 0: IOCFUnserialize (IOKit XML format) */

    /* Minimal valid IOKit plist */
    write_seed(dir, "xml_minimal", 0,
        "<?xml version=\"1.0\"?>"
        "<plist version=\"1.0\">"
        "<dict><key>a</key><integer>1</integer></dict>"
        "</plist>", 93);

    /* IOSurface property dict */
    write_seed(dir, "xml_iosurface_props", 0,
        "<dict>"
        "<key>IOSurfaceWidth</key><integer>64</integer>"
        "<key>IOSurfaceHeight</key><integer>64</integer>"
        "<key>IOSurfaceBytesPerRow</key><integer>256</integer>"
        "<key>IOSurfaceBytesPerElement</key><integer>4</integer>"
        "<key>IOSurfaceAllocSize</key><integer>16384</integer>"
        "<key>IOSurfacePixelFormat</key><integer>1111970369</integer>"
        "</dict>", 310);

    /* Nested dict */
    write_seed(dir, "xml_nested", 0,
        "<dict>"
        "<key>outer</key>"
        "<dict><key>inner</key>"
        "<dict><key>deep</key><integer>42</integer></dict>"
        "</dict></dict>", 110);

    /* Array inside dict */
    write_seed(dir, "xml_array", 0,
        "<dict><key>arr</key>"
        "<array>"
        "<integer>0</integer>"
        "<integer>-1</integer>"
        "<integer>18446744073709551615</integer>"
        "<string>AAAA</string>"
        "<data>QUFBQQ==</data>"
        "</array></dict>", 160);

    /* Large integer values (potential overflow) */
    write_seed(dir, "xml_bigint", 0,
        "<dict>"
        "<key>max64</key><integer>18446744073709551615</integer>"
        "<key>min64</key><integer>-9223372036854775808</integer>"
        "<key>zero</key><integer>0</integer>"
        "<key>neg1</key><integer>-1</integer>"
        "</dict>", 193);

    /* Data blob */
    write_seed(dir, "xml_data", 0,
        "<dict><key>blob</key>"
        "<data>QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQQ==</data>"
        "</dict>", 100);

    /* Boolean values */
    write_seed(dir, "xml_bool", 0,
        "<dict><key>t</key><true/><key>f</key><false/></dict>", 51);

    /* Empty containers */
    write_seed(dir, "xml_empty", 0,
        "<dict></dict>", 13);

    write_seed(dir, "xml_empty_arr", 0,
        "<array></array>", 15);

    /* IOKit set type (less common) */
    write_seed(dir, "xml_set", 0,
        "<dict><key>s</key>"
        "<set><integer>1</integer><integer>2</integer></set>"
        "</dict>", 70);

    /* Deeply nested (parser depth stress) */
    {
        char deep[4096];
        int off = 0;
        for (int i = 0; i < 50 && off < 3900; i++)
            off += snprintf(deep + off, sizeof(deep) - off,
                           "<dict><key>d%d</key>", i);
        off += snprintf(deep + off, sizeof(deep) - off, "<integer>0</integer>");
        for (int i = 0; i < 50 && off < 4090; i++)
            off += snprintf(deep + off, sizeof(deep) - off, "</dict>");
        write_seed(dir, "xml_deep_nest", 0, deep, off);
    }

    /* Malformed but parseable fragments */
    write_seed(dir, "xml_unclosed", 0,
        "<dict><key>x</key><integer>1</integer>", 38);

    write_seed(dir, "xml_bad_type", 0,
        "<dict><key>x</key><badtype>hello</badtype></dict>", 49);

    /* Path 1: CFPropertyListCreateWithData (binary plist) */

    /* Minimal binary plist: bplist00 header + single int */
    {
        uint8_t bplist[] = {
            0x62, 0x70, 0x6C, 0x69, 0x73, 0x74, 0x30, 0x30, /* bplist00 */
            0x10, 0x01, /* int(1) */
            0x08, 0x00, 0x00, 0x00, 0x00, 0x00, /* offset table */
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, /* trailer */
            0x00, 0x01, 0x01, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09
        };
        write_seed(dir, "bplist_minimal", 1, bplist, sizeof(bplist));
    }

    /* Binary plist with just the header (truncated) */
    {
        uint8_t hdr[] = {0x62, 0x70, 0x6C, 0x69, 0x73, 0x74, 0x30, 0x30};
        write_seed(dir, "bplist_truncated", 1, hdr, sizeof(hdr));
    }

    /* Binary plist with large offset table values */
    {
        uint8_t bad[64];
        memcpy(bad, "bplist00", 8);
        memset(bad + 8, 0xFF, 56);
        write_seed(dir, "bplist_bad_offsets", 1, bad, sizeof(bad));
    }

    /* Null bytes after header */
    {
        uint8_t zeros[128];
        memcpy(zeros, "bplist00", 8);
        memset(zeros + 8, 0, 120);
        write_seed(dir, "bplist_zeros", 1, zeros, sizeof(zeros));
    }

    /* Path 2: IOCFUnserialize with alternate allocator */
    write_seed(dir, "xml_alloc2", 2,
        "<dict><key>a</key><integer>1</integer></dict>", 45);

    /* Path 3: mutable containers */
    {
        uint8_t bplist[] = {
            0x62, 0x70, 0x6C, 0x69, 0x73, 0x74, 0x30, 0x30,
            0x10, 0x42, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x09
        };
        write_seed(dir, "bplist_mutable", 3, bplist, sizeof(bplist));
    }

    printf("Done.\n");
    return 0;
}
