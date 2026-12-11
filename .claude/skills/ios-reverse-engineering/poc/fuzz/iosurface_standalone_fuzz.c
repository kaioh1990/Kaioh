/*
 * iosurface_standalone_fuzz.c — standalone IOSurface external method fuzzer
 *
 * No libFuzzer dependency. Runs on macOS arm64e with just Apple clang.
 * Generates random mutations and fires them at IOSurfaceRoot's external
 * methods. Logs every call and its return code. A kernel panic is the signal.
 *
 * Build:
 *   clang -g -O1 -framework IOKit -framework CoreFoundation \
 *         -o iosurface_standalone_fuzz iosurface_standalone_fuzz.c
 *
 * Run:
 *   ./iosurface_standalone_fuzz 2>&1 | tee fuzz_log.txt
 *
 * Run in a VM with snapshots if possible. This WILL talk to the live kernel.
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

static void mutate(uint8_t *buf, size_t len, uint32_t *rng) {
    uint32_t nmuts = 1 + (xorshift32(rng) % 8);
    for (uint32_t m = 0; m < nmuts; m++) {
        uint32_t pos = xorshift32(rng) % len;
        uint32_t op = xorshift32(rng) % 6;
        switch (op) {
            case 0: buf[pos] = xorshift32(rng) & 0xFF; break;
            case 1: buf[pos] ^= 1 << (xorshift32(rng) % 8); break;
            case 2: buf[pos] = 0; break;
            case 3: buf[pos] = 0xFF; break;
            case 4: buf[pos] = 0x41; break;
            case 5: /* swap two bytes */
                { uint32_t p2 = xorshift32(rng) % len;
                  uint8_t t = buf[pos]; buf[pos] = buf[p2]; buf[p2] = t; }
                break;
        }
    }
}

int main(int argc, char **argv) {
    uint64_t max_iters = 0; /* 0 = unlimited */
    if (argc > 1) max_iters = strtoull(argv[1], NULL, 0);

    signal(SIGUSR1, stats_handler);
    signal(SIGINT, stats_handler);

    /* Open IOSurfaceRoot */
    io_service_t svc = IOServiceGetMatchingService(
        kIOMainPortDefault, IOServiceMatching("IOSurfaceRoot"));
    if (!svc) {
        fprintf(stderr, "FATAL: IOSurfaceRoot not found\n");
        return 1;
    }
    kern_return_t kr = IOServiceOpen(svc, mach_task_self(), 0, &g_conn);
    IOObjectRelease(svc);
    if (kr != KERN_SUCCESS || !g_conn) {
        fprintf(stderr, "FATAL: IOServiceOpen failed: 0x%x\n", kr);
        return 1;
    }
    fprintf(stderr, "[fuzz] IOSurfaceRoot opened: conn=0x%x\n", g_conn);
    fprintf(stderr, "[fuzz] Send SIGUSR1 for stats, SIGINT to stop\n");
    fprintf(stderr, "[fuzz] PID: %d\n", getpid());

    g_start = time(NULL);
    uint32_t rng = (uint32_t)time(NULL) ^ (uint32_t)getpid();

    /* Base input templates */
    uint8_t input[4096];
    uint64_t scalar_in[16];
    uint64_t scalar_out[16];
    uint8_t struct_out[4096];

    while (max_iters == 0 || g_iterations < max_iters) {
        g_iterations++;

        /* Generate random parameters */
        uint32_t selector = xorshift32(&rng) % 32;
        uint32_t n_scalar_in = xorshift32(&rng) % 17;
        size_t struct_in_size = xorshift32(&rng) % 2048;
        uint32_t want_scalar_out = xorshift32(&rng) & 1;
        uint32_t want_struct_out = xorshift32(&rng) & 1;

        /* Fill scalar inputs with interesting values */
        for (uint32_t i = 0; i < n_scalar_in; i++) {
            uint32_t val_type = xorshift32(&rng) % 8;
            switch (val_type) {
                case 0: scalar_in[i] = 0; break;
                case 1: scalar_in[i] = 1; break;
                case 2: scalar_in[i] = 0xFFFFFFFF; break;
                case 3: scalar_in[i] = 0xFFFFFFFFFFFFFFFFULL; break;
                case 4: scalar_in[i] = 0x4141414141414141ULL; break;
                case 5: scalar_in[i] = xorshift32(&rng); break;
                case 6: scalar_in[i] = (uint64_t)xorshift32(&rng) << 32 |
                                        xorshift32(&rng); break;
                case 7: scalar_in[i] = 0x80000000; break;
            }
        }

        /* Fill struct input */
        if (struct_in_size > 0) {
            /* Start from pattern, then mutate */
            uint32_t pattern = xorshift32(&rng) % 4;
            switch (pattern) {
                case 0: memset(input, 0, struct_in_size); break;
                case 1: memset(input, 0x41, struct_in_size); break;
                case 2: memset(input, 0xFF, struct_in_size); break;
                case 3: /* bplist00 header */
                    memset(input, 0, struct_in_size);
                    if (struct_in_size >= 8)
                        memcpy(input, "bplist00", 8);
                    break;
            }
            mutate(input, struct_in_size, &rng);
        }

        uint32_t scalar_out_count = want_scalar_out ? 16 : 0;
        size_t struct_out_size = want_struct_out ? sizeof(struct_out) : 0;

        kr = IOConnectCallMethod(g_conn, selector,
            n_scalar_in > 0 ? scalar_in : NULL,
            n_scalar_in,
            struct_in_size > 0 ? input : NULL,
            struct_in_size,
            want_scalar_out ? scalar_out : NULL,
            want_scalar_out ? &scalar_out_count : NULL,
            want_struct_out ? struct_out : NULL,
            want_struct_out ? &struct_out_size : NULL);

        /* Log interesting results (not the common rejections) */
        if (kr != 0xe00002bc /* badArgument */ &&
            kr != 0xe00002c2 /* unsupported */ &&
            kr != 0xe00002cd /* noPermission */ &&
            kr != 0xe00002be /* invalid */ &&
            kr != 0 /* success on release/lookup is expected */) {
            g_interesting++;
            fprintf(stderr, "[!] iter=%llu sel=%u nscalar=%u structsz=%zu "
                    "kr=0x%x scalar_out_cnt=%u struct_out_sz=%zu\n",
                    g_iterations, selector, n_scalar_in,
                    struct_in_size, kr, scalar_out_count, struct_out_size);

            /* Dump the input that caused it */
            fprintf(stderr, "    scalars:");
            for (uint32_t i = 0; i < n_scalar_in && i < 4; i++)
                fprintf(stderr, " 0x%llx", scalar_in[i]);
            fprintf(stderr, "\n");

            if (struct_in_size > 0 && struct_in_size <= 64) {
                fprintf(stderr, "    struct:");
                for (size_t i = 0; i < struct_in_size; i++)
                    fprintf(stderr, " %02x", input[i]);
                fprintf(stderr, "\n");
            }
        }

        /* Also log any successful calls that return data */
        if (kr == KERN_SUCCESS) {
            if (want_scalar_out && scalar_out_count > 0) {
                int has_nonzero = 0;
                for (uint32_t i = 0; i < scalar_out_count; i++)
                    if (scalar_out[i]) has_nonzero = 1;
                if (has_nonzero) {
                    g_interesting++;
                    fprintf(stderr, "[+] iter=%llu sel=%u RETURNED DATA "
                            "scalar_out[%u]:", g_iterations, selector,
                            scalar_out_count);
                    for (uint32_t i = 0; i < scalar_out_count; i++)
                        fprintf(stderr, " 0x%llx", scalar_out[i]);
                    fprintf(stderr, "\n");
                }
            }
            if (want_struct_out && struct_out_size > 0) {
                g_interesting++;
                fprintf(stderr, "[+] iter=%llu sel=%u STRUCT OUT %zu bytes\n",
                        g_iterations, selector, struct_out_size);
            }
        }

        /* Print progress every 100k iterations */
        if ((g_iterations % 100000) == 0) {
            time_t elapsed = time(NULL) - g_start;
            if (elapsed == 0) elapsed = 1;
            fprintf(stderr, "[progress] %llu iters, %llu interesting, "
                    "%llu/sec\n",
                    g_iterations, g_interesting,
                    g_iterations / (uint64_t)elapsed);
        }
    }

    fprintf(stderr, "[done] %llu iterations, %llu interesting\n",
            g_iterations, g_interesting);
    IOServiceClose(g_conn);
    return 0;
}
