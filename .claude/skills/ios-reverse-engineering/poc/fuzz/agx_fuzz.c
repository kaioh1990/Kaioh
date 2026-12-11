/*
 * agx_fuzz.c — fuzzer for AGXAccelerator / AGXFamilyAccelerator
 *
 * Both accept user client type 1 from sandbox.
 * GPU drivers are historically rich in bugs due to complex
 * shared memory management and command buffer parsing.
 *
 * Build:
 *   /opt/homebrew/opt/llvm/bin/clang -g -O1 \
 *       -fsanitize=fuzzer,address,undefined \
 *       -framework IOKit -framework CoreFoundation \
 *       -o agx_fuzz agx_fuzz.c
 */

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <mach/mach.h>
#include <IOKit/IOKitLib.h>

#define MAX_SELECTORS 64

static io_connect_t g_conn_agx = 0;
static io_connect_t g_conn_family = 0;
static int g_agx_ok = 0;
static int g_family_ok = 0;
static int g_initialized = 0;

static void init_connections(void) {
    if (g_initialized) return;
    g_initialized = 1;

    kern_return_t kr;

    io_service_t svc = IOServiceGetMatchingService(
        kIOMasterPortDefault,
        IOServiceMatching("AGXAccelerator"));
    if (svc) {
        kr = IOServiceOpen(svc, mach_task_self(), 1, &g_conn_agx);
        g_agx_ok = (kr == KERN_SUCCESS);
        fprintf(stderr, "[agx_fuzz] AGXAccelerator type=1: %s (0x%x)\n",
                g_agx_ok ? "OK" : "FAIL", kr);
        IOObjectRelease(svc);
    }

    svc = IOServiceGetMatchingService(
        kIOMasterPortDefault,
        IOServiceMatching("AGXFamilyAccelerator"));
    if (svc) {
        kr = IOServiceOpen(svc, mach_task_self(), 1, &g_conn_family);
        g_family_ok = (kr == KERN_SUCCESS);
        fprintf(stderr, "[agx_fuzz] AGXFamilyAccelerator type=1: %s (0x%x)\n",
                g_family_ok ? "OK" : "FAIL", kr);
        IOObjectRelease(svc);
    }

    if (!g_agx_ok && !g_family_ok) {
        fprintf(stderr, "[agx_fuzz] No AGX connections available\n");
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    init_connections();

    if (size < 3) return 0;

    uint8_t target = data[0] & 1; /* 0=AGX, 1=Family */
    uint8_t selector = data[1] % MAX_SELECTORS;
    uint8_t call_style = data[2];

    io_connect_t conn;
    if (target == 0 && g_agx_ok) {
        conn = g_conn_agx;
    } else if (target == 1 && g_family_ok) {
        conn = g_conn_family;
    } else if (g_agx_ok) {
        conn = g_conn_agx;
    } else if (g_family_ok) {
        conn = g_conn_family;
    } else {
        return 0;
    }

    const uint8_t *payload = data + 3;
    size_t payload_len = size - 3;

    uint64_t scalar_in[16];
    uint64_t scalar_out[16];
    uint32_t scalar_out_cnt = 16;
    uint8_t struct_out[4096];
    size_t struct_out_size = sizeof(struct_out);

    memset(scalar_out, 0, sizeof(scalar_out));
    memset(struct_out, 0, sizeof(struct_out));

    size_t n_scalars = 0;
    for (size_t i = 0; i < 8 && i * 8 < payload_len; i++) {
        scalar_in[i] = 0;
        size_t avail = payload_len - i * 8;
        memcpy(&scalar_in[i], payload + i * 8, avail < 8 ? avail : 8);
        n_scalars = i + 1;
    }

    kern_return_t kr;

    switch (call_style & 0x3) {
    case 0:
        kr = IOConnectCallScalarMethod(
            conn, selector,
            scalar_in, (uint32_t)(n_scalars > 6 ? 6 : n_scalars),
            scalar_out, &scalar_out_cnt);
        break;
    case 1:
        kr = IOConnectCallStructMethod(
            conn, selector,
            payload, payload_len,
            struct_out, &struct_out_size);
        break;
    case 2: {
        uint32_t sc = n_scalars > 4 ? 4 : (uint32_t)n_scalars;
        size_t off = sc * 8;
        const void *si = (off < payload_len) ? payload + off : NULL;
        size_t si_len = (off < payload_len) ? payload_len - off : 0;
        kr = IOConnectCallMethod(
            conn, selector,
            scalar_in, sc, si, si_len,
            scalar_out, &scalar_out_cnt,
            struct_out, &struct_out_size);
        break;
    }
    case 3:
        kr = IOConnectCallStructMethod(
            conn, selector,
            payload, payload_len,
            struct_out, &struct_out_size);
        break;
    }

    (void)kr;
    return 0;
}
