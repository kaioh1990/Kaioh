/*
 * seed_gen.c — generate seed corpus for the IOSurface fuzzer
 *
 * Each seed is a valid wire-format input that exercises a known
 * IOSurface external method selector. The fuzzer mutates from here.
 *
 * Build:  clang -o seed_gen seed_gen.c
 * Run:    mkdir -p seeds && ./seed_gen seeds/
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void write_seed(const char *dir, const char *name,
                       const uint8_t *data, size_t len) {
    char path[512];
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    FILE *f = fopen(path, "wb");
    if (!f) { perror(path); return; }
    fwrite(data, 1, len, f);
    fclose(f);
    printf("  wrote %s (%zu bytes)\n", path, len);
}

static void make_seed(const char *dir, const char *name,
                      uint8_t selector, uint8_t flags,
                      const uint64_t *scalars, uint32_t nscalars,
                      const uint8_t *structbuf, uint16_t structsz) {
    uint8_t buf[8192];
    size_t off = 0;

    buf[off++] = selector & 0x1F;
    buf[off++] = flags;
    buf[off++] = nscalars & 0xFF;
    buf[off++] = (nscalars >> 8) & 0xFF;
    buf[off++] = structsz & 0xFF;
    buf[off++] = (structsz >> 8) & 0xFF;

    if (flags & 1) {
        for (uint32_t i = 0; i < nscalars; i++) {
            memcpy(buf + off, &scalars[i], 8);
            off += 8;
        }
    }
    if ((flags & 2) && structbuf && structsz > 0) {
        memcpy(buf + off, structbuf, structsz);
        off += structsz;
    }

    write_seed(dir, name, buf, off);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <seeds_dir>\n", argv[0]);
        return 1;
    }
    const char *dir = argv[1];

    printf("Generating IOSurface fuzzer seeds...\n");

    /* Selector 0: s_create_surface — struct input (serialized props) */
    {
        /* Minimal binary plist with IOSurface properties */
        uint8_t props[] = {
            /* Just zeros — the fuzzer will mutate into valid plists */
            0x62, 0x70, 0x6C, 0x69, 0x73, 0x74, 0x30, 0x30, /* bplist00 */
            0xD4, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        };
        make_seed(dir, "sel0_create_struct", 0, 0x0E, NULL, 0, props, sizeof(props));
    }

    /* Selector 1: s_release_surface — scalar input (surface ID) */
    {
        uint64_t s[] = {999}; /* bogus ID */
        make_seed(dir, "sel1_release_scalar", 1, 0x05, s, 1, NULL, 0);
    }

    /* Selector 6: s_get_value — scalar input (surface ID + key) */
    {
        uint64_t s[] = {1, 0};
        make_seed(dir, "sel6_getvalue", 6, 0x0D, s, 2, NULL, 0);
    }

    /* Selector 9: s_set_value — scalar + struct input */
    {
        uint64_t s[] = {1};
        uint8_t val[64] = {0};
        make_seed(dir, "sel9_setvalue", 9, 0x07, s, 1, val, sizeof(val));
    }

    /* Selector 10: s_remove_value */
    {
        uint64_t s[] = {1, 0};
        make_seed(dir, "sel10_rmvalue", 10, 0x05, s, 2, NULL, 0);
    }

    /* Selector 11: s_lookup_surface — scalar (surface ID) */
    {
        uint64_t s[] = {1};
        make_seed(dir, "sel11_lookup", 11, 0x0D, s, 1, NULL, 0);
    }

    /* Selector 12: s_set_identity */
    {
        uint64_t s[] = {1, 0, 0, 0};
        make_seed(dir, "sel12_identity", 12, 0x05, s, 4, NULL, 0);
    }

    /* Selectors 15-18: various property accessors */
    for (int sel = 15; sel <= 18; sel++) {
        char name[64];
        snprintf(name, sizeof(name), "sel%d_prop", sel);
        uint64_t s[] = {1, 0};
        make_seed(dir, name, sel, 0x0D, s, 2, NULL, 0);
    }

    /* Pure struct inputs at various selectors */
    for (int sel = 0; sel < 20; sel++) {
        char name[64];
        uint8_t zeros[256] = {0};
        snprintf(name, sizeof(name), "sel%d_bigstruct", sel);
        make_seed(dir, name, sel, 0x0E, NULL, 0, zeros, sizeof(zeros));
    }

    /* Selector 0 with plausible property values as scalars */
    {
        uint64_t s[] = {64, 64, 256, 4, 16384, 0x42475241};
        make_seed(dir, "sel0_scalar_props", 0, 0x0D, s, 6, NULL, 0);
    }

    printf("Done.\n");
    return 0;
}
