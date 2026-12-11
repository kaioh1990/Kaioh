/*
 * applejpeg_fuzz.c — structure-aware fuzzer for AppleJPEGDriver
 *
 * AppleJPEGDriver has 6 user client types (0-5), the largest
 * sandbox-reachable IOKit attack surface on this device.
 * This fuzzer opens each type and feeds fuzzed external method
 * inputs across all available selectors.
 *
 * Build (requires Homebrew LLVM):
 *   /opt/homebrew/opt/llvm/bin/clang -g -O1 \
 *       -fsanitize=fuzzer,address,undefined \
 *       -framework IOKit -framework CoreFoundation \
 *       -o applejpeg_fuzz applejpeg_fuzz.c
 *
 * Run:
 *   mkdir -p corpus_jpeg
 *   ./applejpeg_fuzz corpus_jpeg -max_len=4096 -timeout=5
 */

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <mach/mach.h>
#include <IOKit/IOKitLib.h>

#define MAX_SELECTORS 64
#define MAX_CLIENT_TYPES 6

static io_connect_t g_conns[MAX_CLIENT_TYPES];
static int g_conn_valid[MAX_CLIENT_TYPES];
static int g_initialized = 0;

static void init_connections(void) {
    if (g_initialized) return;
    g_initialized = 1;

    io_service_t service = IOServiceGetMatchingService(
        kIOMasterPortDefault,
        IOServiceMatching("AppleJPEGDriver"));
    if (!service) {
        fprintf(stderr, "[jpeg_fuzz] AppleJPEGDriver not found\n");
        return;
    }

    for (uint32_t type = 0; type < MAX_CLIENT_TYPES; type++) {
        kern_return_t kr = IOServiceOpen(service, mach_task_self(), type, &g_conns[type]);
        if (kr == KERN_SUCCESS) {
            g_conn_valid[type] = 1;
            fprintf(stderr, "[jpeg_fuzz] type %u conn=0x%x\n", type, g_conns[type]);
        } else {
            g_conn_valid[type] = 0;
            fprintf(stderr, "[jpeg_fuzz] type %u failed: 0x%x\n", type, kr);
        }
    }
    IOObjectRelease(service);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    init_connections();

    if (size < 4) return 0;

    uint8_t client_type = data[0] % MAX_CLIENT_TYPES;
    uint8_t selector = data[1] % MAX_SELECTORS;
    uint8_t call_style = data[2];
    /* data[3] reserved for flags */

    if (!g_conn_valid[client_type]) return 0;

    const uint8_t *payload = data + 4;
    size_t payload_len = size - 4;

    kern_return_t kr;
    uint64_t scalar_in[16];
    uint64_t scalar_out[16];
    uint32_t scalar_out_cnt = 16;
    uint8_t struct_out[4096];
    size_t struct_out_size = sizeof(struct_out);

    memset(scalar_out, 0, sizeof(scalar_out));
    memset(struct_out, 0, sizeof(struct_out));

    /* Fill scalar inputs from payload */
    size_t n_scalars = 0;
    if (payload_len >= 8) {
        for (size_t i = 0; i < 8 && i * 8 < payload_len; i++) {
            if (i * 8 + 8 <= payload_len) {
                memcpy(&scalar_in[i], payload + i * 8, 8);
            } else {
                scalar_in[i] = 0;
                memcpy(&scalar_in[i], payload + i * 8, payload_len - i * 8);
            }
            n_scalars = i + 1;
        }
    }

    switch (call_style & 0x3) {
    case 0:
        /* Scalar-only call */
        kr = IOConnectCallScalarMethod(
            g_conns[client_type], selector,
            scalar_in, (uint32_t)(n_scalars > 6 ? 6 : n_scalars),
            scalar_out, &scalar_out_cnt);
        break;

    case 1:
        /* Struct input call */
        kr = IOConnectCallStructMethod(
            g_conns[client_type], selector,
            payload, payload_len,
            struct_out, &struct_out_size);
        break;

    case 2: {
        /* Mixed: scalar + struct */
        uint32_t sc_cnt = n_scalars > 4 ? 4 : (uint32_t)n_scalars;
        size_t struct_off = sc_cnt * 8;
        const void *struct_in = NULL;
        size_t struct_in_size = 0;
        if (struct_off < payload_len) {
            struct_in = payload + struct_off;
            struct_in_size = payload_len - struct_off;
        }
        kr = IOConnectCallMethod(
            g_conns[client_type], selector,
            scalar_in, sc_cnt,
            struct_in, struct_in_size,
            scalar_out, &scalar_out_cnt,
            struct_out, &struct_out_size);
        break;
    }

    case 3:
        /* Struct-only with large output buffer */
        struct_out_size = sizeof(struct_out);
        kr = IOConnectCallStructMethod(
            g_conns[client_type], selector,
            payload, payload_len,
            struct_out, &struct_out_size);
        break;
    }

    (void)kr;
    return 0;
}
