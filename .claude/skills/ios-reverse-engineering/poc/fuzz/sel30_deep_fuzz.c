/*
 * sel30_deep_fuzz.c — targeted fuzzer for IOSurface selector 30
 *
 * Selector 30 returns kIOReturnExclusiveAccess (0xe00002c1), meaning it
 * passes input validation and reaches a deeper code path. This fuzzer
 * exhaustively explores selector 30's input space:
 *   - Scalar counts 0-16
 *   - Various scalar value patterns
 *   - Struct inputs of various sizes and patterns
 *   - Combined scalar + struct inputs
 *
 * Also probes selectors 28-31 (neighbors) for similar behavior.
 *
 * Build:
 *   clang -g -O1 -framework IOKit -framework CoreFoundation \
 *         -o sel30_deep_fuzz sel30_deep_fuzz.c
 */

#include <IOKit/IOKitLib.h>
#include <CoreFoundation/CoreFoundation.h>
#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <signal.h>

static io_connect_t g_conn = 0;
static uint64_t g_iterations = 0;
static uint64_t g_interesting = 0;
static time_t g_start;

static void stats_handler(int sig) {
    (void)sig;
    time_t elapsed = time(NULL) - g_start;
    if (elapsed == 0) elapsed = 1;
    fprintf(stderr, "\n[stats] %llu iterations, %llu interesting, "
            "%llu iter/sec, %ld seconds\n",
            g_iterations, g_interesting,
            g_iterations / (uint64_t)elapsed, (long)elapsed);
    if (sig == SIGINT) exit(0);
}

static uint32_t xorshift32(uint32_t *state) {
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

static void probe(uint32_t selector, const uint64_t *scalar_in,
                  uint32_t n_scalar, const void *struct_in,
                  size_t struct_in_size, const char *desc) {
    g_iterations++;

    uint64_t scalar_out[16] = {0};
    uint32_t scalar_out_count = 16;
    uint8_t struct_out[4096] = {0};
    size_t struct_out_size = sizeof(struct_out);

    kern_return_t kr = IOConnectCallMethod(g_conn, selector,
        n_scalar > 0 ? scalar_in : NULL, n_scalar,
        struct_in_size > 0 ? struct_in : NULL, struct_in_size,
        scalar_out, &scalar_out_count,
        struct_out, &struct_out_size);

    /* Log everything that isn't badArgument/unsupported/noPermission */
    if (kr != 0xe00002bc && kr != 0xe00002c2 && kr != 0xe00002cd &&
        kr != 0xe00002be) {
        g_interesting++;
        fprintf(stderr, "[!] sel=%u kr=0x%x desc=%s nscalar=%u "
                "structsz=%zu scalar_out=%u struct_out=%zu\n",
                selector, kr, desc, n_scalar, struct_in_size,
                scalar_out_count, struct_out_size);

        if (n_scalar > 0) {
            fprintf(stderr, "    scalars:");
            for (uint32_t i = 0; i < n_scalar; i++)
                fprintf(stderr, " 0x%llx", scalar_in[i]);
            fprintf(stderr, "\n");
        }

        /* Check for kernel pointer patterns in output */
        for (uint32_t i = 0; i < scalar_out_count; i++) {
            if ((scalar_out[i] & 0xFFFFFF0000000000ULL) == 0xFFFFFE0000000000ULL ||
                (scalar_out[i] & 0xFFFFFF0000000000ULL) == 0xFFFFFF0000000000ULL) {
                fprintf(stderr, "    [!!!] KERNEL PTR in scalar_out[%u]: "
                        "0x%llx\n", i, scalar_out[i]);
            }
        }

        if (struct_out_size > 0) {
            uint64_t *ptrs = (uint64_t *)struct_out;
            size_t nptrs = struct_out_size / 8;
            for (size_t i = 0; i < nptrs; i++) {
                if ((ptrs[i] & 0xFFFFFF0000000000ULL) == 0xFFFFFE0000000000ULL ||
                    (ptrs[i] & 0xFFFFFF0000000000ULL) == 0xFFFFFF0000000000ULL) {
                    fprintf(stderr, "    [!!!] KERNEL PTR in struct_out[%zu]: "
                            "0x%llx\n", i * 8, ptrs[i]);
                }
            }
        }

        /* Log if we got KERN_SUCCESS — that's especially interesting */
        if (kr == KERN_SUCCESS) {
            fprintf(stderr, "    [***] SUCCESS on sel %u!\n", selector);
        }
    }
}

int main(void) {
    signal(SIGUSR1, stats_handler);
    signal(SIGINT, stats_handler);

    io_service_t svc = IOServiceGetMatchingService(
        kIOMainPortDefault, IOServiceMatching("IOSurfaceRoot"));
    if (!svc) { fprintf(stderr, "FATAL: no IOSurfaceRoot\n"); return 1; }
    kern_return_t kr = IOServiceOpen(svc, mach_task_self(), 0, &g_conn);
    IOObjectRelease(svc);
    if (kr != KERN_SUCCESS) {
        fprintf(stderr, "FATAL: open failed 0x%x\n", kr);
        return 1;
    }
    fprintf(stderr, "[sel30] IOSurfaceRoot opened, conn=0x%x, PID=%d\n",
            g_conn, getpid());

    g_start = time(NULL);
    uint32_t rng = (uint32_t)time(NULL) ^ (uint32_t)getpid();

    /* Phase 1: Systematic sweep of selectors 28-31 with varying scalar counts */
    fprintf(stderr, "\n=== Phase 1: Selector sweep (28-31) × scalar counts ===\n");
    for (uint32_t sel = 28; sel <= 31; sel++) {
        for (uint32_t nsc = 0; nsc <= 16; nsc++) {
            uint64_t scalars[16] = {0};
            char desc[64];
            snprintf(desc, sizeof(desc), "phase1_sel%u_nsc%u_zeros", sel, nsc);
            probe(sel, scalars, nsc, NULL, 0, desc);

            for (int i = 0; i < 16; i++) scalars[i] = 0xFFFFFFFFFFFFFFFFULL;
            snprintf(desc, sizeof(desc), "phase1_sel%u_nsc%u_ff", sel, nsc);
            probe(sel, scalars, nsc, NULL, 0, desc);

            for (int i = 0; i < 16; i++) scalars[i] = i + 1;
            snprintf(desc, sizeof(desc), "phase1_sel%u_nsc%u_seq", sel, nsc);
            probe(sel, scalars, nsc, NULL, 0, desc);
        }
    }

    /* Phase 2: Selector 30 with struct inputs */
    fprintf(stderr, "\n=== Phase 2: Selector 30 + struct inputs ===\n");
    {
        size_t sizes[] = {4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096};
        uint8_t buf[4096];
        for (int si = 0; si < 11; si++) {
            size_t sz = sizes[si];

            /* Zero struct */
            memset(buf, 0, sz);
            char desc[64];
            snprintf(desc, sizeof(desc), "phase2_struct_%zu_zero", sz);
            probe(30, NULL, 0, buf, sz, desc);

            /* 0xFF struct */
            memset(buf, 0xFF, sz);
            snprintf(desc, sizeof(desc), "phase2_struct_%zu_ff", sz);
            probe(30, NULL, 0, buf, sz, desc);

            /* bplist header */
            memset(buf, 0, sz);
            if (sz >= 8) memcpy(buf, "bplist00", 8);
            snprintf(desc, sizeof(desc), "phase2_struct_%zu_bplist", sz);
            probe(30, NULL, 0, buf, sz, desc);

            /* 1 scalar + struct */
            uint64_t s1[] = {1};
            memset(buf, 0x41, sz);
            snprintf(desc, sizeof(desc), "phase2_1sc_struct_%zu", sz);
            probe(30, s1, 1, buf, sz, desc);
        }
    }

    /* Phase 3: Create a real IOSurface, then use its ID as scalar input */
    fprintf(stderr, "\n=== Phase 3: Real IOSurface ID as input ===\n");
    {
        /* Create a surface using IOSurfaceCreate */
        CFMutableDictionaryRef props = CFDictionaryCreateMutable(
            NULL, 0, &kCFTypeDictionaryKeyCallBacks,
            &kCFTypeDictionaryValueCallBacks);
        int w = 64, h = 64, bpr = 256, bpp = 4, alloc = 64*256;
        CFNumberRef nw = CFNumberCreate(NULL, kCFNumberIntType, &w);
        CFNumberRef nh = CFNumberCreate(NULL, kCFNumberIntType, &h);
        CFNumberRef nbpr = CFNumberCreate(NULL, kCFNumberIntType, &bpr);
        CFNumberRef nbpp = CFNumberCreate(NULL, kCFNumberIntType, &bpp);
        CFNumberRef nalloc = CFNumberCreate(NULL, kCFNumberIntType, &alloc);
        int pf = 0x42475241; /* BGRA */
        CFNumberRef npf = CFNumberCreate(NULL, kCFNumberIntType, &pf);

        CFDictionarySetValue(props, CFSTR("IOSurfaceWidth"), nw);
        CFDictionarySetValue(props, CFSTR("IOSurfaceHeight"), nh);
        CFDictionarySetValue(props, CFSTR("IOSurfaceBytesPerRow"), nbpr);
        CFDictionarySetValue(props, CFSTR("IOSurfaceBytesPerElement"), nbpp);
        CFDictionarySetValue(props, CFSTR("IOSurfaceAllocSize"), nalloc);
        CFDictionarySetValue(props, CFSTR("IOSurfacePixelFormat"), npf);

        /* Serialize to binary plist */
        CFDataRef plist_data = CFPropertyListCreateData(
            NULL, props, kCFPropertyListBinaryFormat_v1_0, 0, NULL);

        if (plist_data) {
            const uint8_t *bytes = CFDataGetBytePtr(plist_data);
            size_t len = CFDataGetLength(plist_data);

            /* Use selector 0 (create) with struct input = serialized plist */
            uint64_t sout[16] = {0};
            uint32_t sout_cnt = 16;
            uint8_t struct_out[4096] = {0};
            size_t struct_out_sz = sizeof(struct_out);

            kern_return_t ckr = IOConnectCallMethod(g_conn, 0,
                NULL, 0, bytes, len,
                sout, &sout_cnt, struct_out, &struct_out_sz);

            fprintf(stderr, "[sel30] Create surface via sel 0: kr=0x%x "
                    "sout_cnt=%u struct_out_sz=%zu\n", ckr, sout_cnt,
                    struct_out_sz);

            if (ckr == KERN_SUCCESS && sout_cnt > 0) {
                uint64_t surface_id = sout[0];
                fprintf(stderr, "[sel30] Got surface ID: %llu\n", surface_id);

                /* Now use this real ID with selector 30 */
                uint64_t s[] = {surface_id};
                probe(30, s, 1, NULL, 0, "phase3_real_id");

                /* Try with the ID as a struct input too */
                probe(30, NULL, 0, &surface_id, 8, "phase3_id_as_struct");

                /* Try selector 30 with ID + various second scalars */
                for (uint64_t v = 0; v < 32; v++) {
                    uint64_t s2[] = {surface_id, v};
                    char desc[64];
                    snprintf(desc, sizeof(desc), "phase3_id+%llu", v);
                    probe(30, s2, 2, NULL, 0, desc);
                }
            }
            CFRelease(plist_data);
        }
        CFRelease(props);
        CFRelease(nw); CFRelease(nh); CFRelease(nbpr);
        CFRelease(nbpp); CFRelease(nalloc); CFRelease(npf);
    }

    /* Phase 4: Random mutations focused on selector 30 */
    fprintf(stderr, "\n=== Phase 4: Random mutations on sel 30 (1M iters) ===\n");
    uint8_t mutbuf[4096];
    for (uint64_t i = 0; i < 1000000; i++) {
        uint32_t nsc = xorshift32(&rng) % 17;
        uint64_t scalars[16];
        for (uint32_t j = 0; j < nsc; j++) {
            uint32_t vt = xorshift32(&rng) % 10;
            switch (vt) {
                case 0: scalars[j] = 0; break;
                case 1: scalars[j] = 1; break;
                case 2: scalars[j] = 0xFFFFFFFF; break;
                case 3: scalars[j] = 0xFFFFFFFFFFFFFFFFULL; break;
                case 4: scalars[j] = 0x80000000; break;
                case 5: scalars[j] = 0x7FFFFFFF; break;
                case 6: scalars[j] = xorshift32(&rng); break;
                case 7: scalars[j] = (uint64_t)xorshift32(&rng) << 32; break;
                case 8: scalars[j] = (uint64_t)xorshift32(&rng) << 32 |
                                      xorshift32(&rng); break;
                case 9: scalars[j] = 0x4141414141414141ULL; break;
            }
        }

        size_t ssz = 0;
        if (xorshift32(&rng) & 1) {
            ssz = 1 << (xorshift32(&rng) % 13); /* 1 to 4096 */
            if (ssz > 4096) ssz = 4096;
            memset(mutbuf, xorshift32(&rng) & 0xFF, ssz);
            uint32_t nmuts = 1 + (xorshift32(&rng) % 16);
            for (uint32_t m = 0; m < nmuts; m++)
                mutbuf[xorshift32(&rng) % ssz] = xorshift32(&rng) & 0xFF;
        }

        /* Rotate between selectors 28-31 (90% sel 30, 10% neighbors) */
        uint32_t sel = 30;
        if ((xorshift32(&rng) % 10) == 0)
            sel = 28 + (xorshift32(&rng) % 4);

        probe(sel, scalars, nsc, ssz > 0 ? mutbuf : NULL, ssz, "phase4_rand");

        if ((g_iterations % 100000) == 0) {
            time_t elapsed = time(NULL) - g_start;
            if (elapsed == 0) elapsed = 1;
            fprintf(stderr, "[progress] %llu iters, %llu interesting, %llu/sec\n",
                    g_iterations, g_interesting,
                    g_iterations / (uint64_t)elapsed);
        }
    }

    fprintf(stderr, "\n[done] %llu iterations, %llu interesting\n",
            g_iterations, g_interesting);
    IOServiceClose(g_conn);
    return 0;
}
