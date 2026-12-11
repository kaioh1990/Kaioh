/*
 * jpeg_driver_fuzz.c — coverage-guided AppleJPEGDriver external method fuzzer
 *
 * Runs on macOS arm64e (M1/M2/M3/M4). Links with libFuzzer.
 * AppleJPEGDriver exposes 6 user client types (0-5) — this fuzzer
 * opens all of them and distributes fuzzer inputs across them.
 *
 * Build:
 *   clang -g -O1 -fsanitize=fuzzer,address \
 *         -framework IOKit -framework CoreFoundation \
 *         -o jpeg_driver_fuzz jpeg_driver_fuzz.c
 *
 * Run:
 *   mkdir -p corpus_jpeg seeds_jpeg
 *   ./jpeg_driver_fuzz corpus_jpeg seeds_jpeg -max_len=4096 -jobs=4
 *
 * Wire format (fuzzer input → IOKit call):
 *   [0]       client_type (0-5)
 *   [1]       selector (0-63)
 *   [2]       flags: bit0=has_scalar_in, bit1=has_struct_in,
 *                    bit2=want_scalar_out, bit3=want_struct_out
 *   [3..4]    scalar_in_count (little-endian u16, clamped to 16)
 *   [5..6]    struct_in_size  (little-endian u16, clamped to 4096)
 *   [7..]     payload: scalar_in values (8 bytes each), then struct_in bytes
 */

#include <IOKit/IOKitLib.h>
#include <CoreFoundation/CoreFoundation.h>
#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define NUM_CLIENT_TYPES 6
#define MAX_SELECTOR 64

static io_connect_t g_conns[NUM_CLIENT_TYPES] = {0};
static int g_conn_valid[NUM_CLIENT_TYPES] = {0};
static int g_init_done = 0;

static void ensure_connections(void) {
    if (g_init_done) return;
    g_init_done = 1;

    io_service_t svc = IOServiceGetMatchingService(
        kIOMasterPortDefault, IOServiceMatching("AppleJPEGDriver"));
    if (!svc) {
        fprintf(stderr, "[fuzz] AppleJPEGDriver not found, trying IOSurfaceRoot fallback\n");
        svc = IOServiceGetMatchingService(
            kIOMasterPortDefault, IOServiceMatching("IOSurfaceRoot"));
        if (!svc) {
            fprintf(stderr, "FATAL: no driver found\n");
            exit(1);
        }
        kern_return_t kr = IOServiceOpen(svc, mach_task_self(), 0, &g_conns[0]);
        IOObjectRelease(svc);
        if (kr == KERN_SUCCESS) {
            g_conn_valid[0] = 1;
            fprintf(stderr, "[fuzz] IOSurfaceRoot fallback opened as type 0\n");
        }
        return;
    }

    for (uint32_t t = 0; t < NUM_CLIENT_TYPES; t++) {
        kern_return_t kr = IOServiceOpen(svc, mach_task_self(), t, &g_conns[t]);
        if (kr == KERN_SUCCESS && g_conns[t]) {
            g_conn_valid[t] = 1;
            fprintf(stderr, "[fuzz] AppleJPEGDriver type %u: conn=0x%x\n",
                    t, g_conns[t]);
        } else {
            fprintf(stderr, "[fuzz] AppleJPEGDriver type %u: FAILED 0x%x\n",
                    t, kr);
        }
    }
    IOObjectRelease(svc);

    int any = 0;
    for (int i = 0; i < NUM_CLIENT_TYPES; i++)
        if (g_conn_valid[i]) any = 1;
    if (!any) {
        fprintf(stderr, "FATAL: no AppleJPEGDriver clients opened\n");
        exit(1);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    ensure_connections();

    if (size < 7) return 0;

    uint32_t client_type = data[0] % NUM_CLIENT_TYPES;
    uint32_t selector = data[1] & 0x3F;
    uint8_t flags = data[2];
    uint16_t scalar_in_count = (uint16_t)data[3] | ((uint16_t)data[4] << 8);
    uint16_t struct_in_size  = (uint16_t)data[5] | ((uint16_t)data[6] << 8);

    if (!g_conn_valid[client_type]) return 0;

    if (scalar_in_count > 16) scalar_in_count = 16;
    if (struct_in_size > 4096) struct_in_size = 4096;

    const uint8_t *payload = data + 7;
    size_t payload_len = size - 7;

    uint64_t scalar_in[16] = {0};
    uint32_t actual_scalar_count = 0;
    if (flags & 1) {
        actual_scalar_count = scalar_in_count;
        size_t scalar_bytes = (size_t)actual_scalar_count * 8;
        if (scalar_bytes > payload_len) {
            actual_scalar_count = (uint32_t)(payload_len / 8);
            scalar_bytes = (size_t)actual_scalar_count * 8;
        }
        memcpy(scalar_in, payload, scalar_bytes);
        payload += scalar_bytes;
        payload_len -= scalar_bytes;
    }

    const uint8_t *struct_in = NULL;
    size_t actual_struct_size = 0;
    if (flags & 2) {
        actual_struct_size = struct_in_size;
        if (actual_struct_size > payload_len)
            actual_struct_size = payload_len;
        if (actual_struct_size > 0)
            struct_in = payload;
    }

    uint64_t scalar_out[16] = {0};
    uint32_t scalar_out_count = (flags & 4) ? 16 : 0;

    uint8_t struct_out[4096] = {0};
    size_t struct_out_size = (flags & 8) ? sizeof(struct_out) : 0;

    IOConnectCallMethod(g_conns[client_type], selector,
        (flags & 1) ? scalar_in : NULL,
        actual_scalar_count,
        (flags & 2) ? struct_in : NULL,
        actual_struct_size,
        (flags & 4) ? scalar_out : NULL,
        (flags & 4) ? &scalar_out_count : NULL,
        (flags & 8) ? struct_out : NULL,
        (flags & 8) ? &struct_out_size : NULL);

    return 0;
}
