#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <signal.h>
#include <unistd.h>
#include <fcntl.h>
#include <time.h>
#include <sys/types.h>
#include <sys/sysctl.h>
#include <sys/mman.h>
#include <dlfcn.h>

static int g_jit_enabled = 0;

__attribute__((constructor))
static void check_jit_at_launch(void) {
    void *jit_test = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_JIT, -1, 0);
    if (jit_test != MAP_FAILED) {
        g_jit_enabled = 1;
        munmap(jit_test, 4096);
    }
    fprintf(stderr, "[JIT] MAP_JIT = %s (enable via StikDebug before launching)\n",
            g_jit_enabled ? "ENABLED" : "DISABLED");
}

int bridge_jit_enabled(void) { return g_jit_enabled; }

extern int g_main_argc;
extern char **g_main_argv;
extern void (*g_swift_log_cb)(const char *);
extern void *worker_thread(void *arg);
extern void r564_targeted_exploit(void);
extern void r565_jit_sptm_probe(void);
extern FILE *g_log;
extern void rlog(const char *fmt, ...);

struct round_ctx {
    int round;
    void (*log_callback)(const char *);
};

static int g_crash_fd = -1;
static int g_batch_fd = -1;

static void crash_log_write(const char *msg) {
    if (g_crash_fd >= 0) {
        write(g_crash_fd, msg, strlen(msg));
        fsync(g_crash_fd);
    }
}

static void batch_log_write(const char *msg) {
    if (g_batch_fd >= 0) {
        write(g_batch_fd, msg, strlen(msg));
        fsync(g_batch_fd);
    }
}

static void crash_handler(int sig) {
    const char *name = "UNKNOWN";
    switch (sig) {
        case SIGSEGV: name = "SIGSEGV"; break;
        case SIGBUS:  name = "SIGBUS"; break;
        case SIGABRT: name = "SIGABRT"; break;
        case SIGFPE:  name = "SIGFPE"; break;
        case SIGILL:  name = "SIGILL"; break;
    }
    char msg[256];
    snprintf(msg, sizeof(msg), "[CRASH] Signal %d (%s)\n", sig, name);
    crash_log_write(msg);
    batch_log_write(msg);
    signal(sig, SIG_DFL);
    raise(sig);
}

static void open_crash_log(void) {
    const char *home = getenv("HOME");
    if (!home) home = "/tmp";
    char path[512];
    snprintf(path, sizeof(path), "%s/Documents/bridge_crash.log", home);
    g_crash_fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
}

static void bridge_log(const char *msg) {
    crash_log_write(msg);
    batch_log_write(msg);
    if (g_swift_log_cb) g_swift_log_cb(msg);
}

static const char *mode_for_round(int round) {
    switch (round) {
        case 999: case 1000: case 500: case 516: case 532: case 522:
        case 531: case 517: case 534: case 551: case 552: case 553:
        case 554: case 560: case 561: case 562: case 563: case 564: case 565: case 518: case 520: case 540: case 541: case 547:
        case 548: case 549: case 475: case 485: case 150: case 151:
        case 152: case 153: case 154: case 200: case 201: case 202:
        case 203: case 204: case 205: case 206: case 207: case 208:
        case 209: case 210: case 211: case 212: case 213: case 214:
        case 215: case 216: case 217: case 218: case 219: case 220:
        case 221: case 222: case 223: case 224: case 225: case 226:
        case 230: case 231: case 232: case 233: case 240: case 241:
        case 242: case 243: case 244: case 245: case 246: case 247:
        case 248: case 249: case 250: case 251: case 14:
            return "iosurface_sel17";
        default:
            return NULL;
    }
}

static void *round_trampoline(void *arg) {
    struct round_ctx *ctx = (struct round_ctx *)arg;
    g_swift_log_cb = ctx->log_callback;

    signal(SIGSEGV, crash_handler);
    signal(SIGBUS, crash_handler);
    signal(SIGABRT, crash_handler);

    char round_str[32];
    snprintf(round_str, sizeof(round_str), "%d", ctx->round);

    const char *mode = mode_for_round(ctx->round);
    if (mode) {
        char *fake_argv[] = {"AVEResearch", (char *)mode, round_str, NULL};
        g_main_argc = 3;
        g_main_argv = fake_argv;
    } else {
        char *fake_argv[] = {"AVEResearch", round_str, NULL};
        g_main_argc = 2;
        g_main_argv = fake_argv;
    }

    char msg[128];
    snprintf(msg, sizeof(msg), "[bridge] round %s starting\n", round_str);
    bridge_log(msg);

    if (ctx->round == 520 || ctx->round == 564 || ctx->round == 565 || ctx->round == 566 || ctx->round == 567 || ctx->round == 568 || ctx->round == 569 || ctx->round == 570 || ctx->round == 571 || ctx->round == 572 || ctx->round == 573 || ctx->round == 574 || ctx->round == 575 || ctx->round == 576 || ctx->round == 577 || ctx->round == 578 || ctx->round == 579 || ctx->round == 580 || ctx->round == 581 || ctx->round == 582 || ctx->round == 583 || ctx->round == 584 || ctx->round == 585 || ctx->round == 586 || ctx->round == 587 || ctx->round == 588 || ctx->round == 589 || ctx->round == 590 || ctx->round == 591 || ctx->round == 592 || ctx->round == 593 || ctx->round == 594 || ctx->round == 597) {
        /* Call directly — worker_thread's stack frame is too large */
        const char *home = getenv("HOME");
        if (!home) home = "/tmp";
        char lp[512];
        snprintf(lp, sizeof(lp), "%s/Documents/ave_full_chain.txt", home);
        g_log = fopen(lp, "w");
        if (ctx->round == 565) {
            r565_jit_sptm_probe();
        } else if (ctx->round == 520) {
            extern void r520_credential_patch(void);
            r520_credential_patch();
        } else if (ctx->round == 566) {
            extern void r566_kernel_rw_toctou(void);
            r566_kernel_rw_toctou();
        } else if (ctx->round == 567) {
            extern void r567_ool_corrupt(void);
            r567_ool_corrupt();
        } else if (ctx->round == 568) {
            extern void r568_iosurface_pixel_redirect(void);
            r568_iosurface_pixel_redirect();
        } else if (ctx->round == 569) {
            extern void r569_iosurface_sptm_kread(void);
            r569_iosurface_sptm_kread();
        } else if (ctx->round == 570) {
            extern void r570_iosurface_uaf_spray(void);
            r570_iosurface_uaf_spray();
        } else if (ctx->round == 571) {
            extern void r571_dirtycow_iokit(void);
            r571_dirtycow_iokit();
        } else if (ctx->round == 572) {
            extern void r572_dirtycow_sandbox_escape(void);
            r572_dirtycow_sandbox_escape();
        } else if (ctx->round == 573) {
            extern void r573_kernel_cred_overwrite(void);
            r573_kernel_cred_overwrite();
        } else if (ctx->round == 574) {
            extern void r574_cs_invalid_exploit(void);
            r574_cs_invalid_exploit();
        } else if (ctx->round == 575) {
            extern void r575_iosurface_kread(void);
            r575_iosurface_kread();
        } else if (ctx->round == 576) {
            extern void r576_dirtycow_entitlements(void);
            r576_dirtycow_entitlements();
        } else if (ctx->round == 577) {
            extern void r577_iosurface_bplist_deser(void);
            r577_iosurface_bplist_deser();
        } else if (ctx->round == 578) {
            extern void r578_dirtycow_dyld_got(void);
            r578_dirtycow_dyld_got();
        } else if (ctx->round == 579) {
            extern void r579_got_hijack(void);
            r579_got_hijack();
        } else if (ctx->round == 580) {
            extern void r580_fptr_redirect(void);
            r580_fptr_redirect();
        } else if (ctx->round == 581) {
            extern void r581_weaponized_redirect(void);
            r581_weaponized_redirect();
        } else if (ctx->round == 582) {
            extern void r582_oob_fptr_combo(void);
            r582_oob_fptr_combo();
        } else if (ctx->round == 583) {
            extern void r583_imageio_tiff_oob(void);
            r583_imageio_tiff_oob();
        } else if (ctx->round == 584) {
            extern void r584_cg_zone_oob(void);
            r584_cg_zone_oob();
        } else if (ctx->round == 585) {
            extern void r585_vm_spray_cg_corrupt(void);
            r585_vm_spray_cg_corrupt();
        } else if (ctx->round == 586) {
            extern void r586_bitmap_overflow_weapon(void);
            r586_bitmap_overflow_weapon();
        } else if (ctx->round == 587) {
            extern void r587_iosurface_jit_chain(void);
            r587_iosurface_jit_chain();
        } else if (ctx->round == 588) {
            extern void r588_cs_invalid_iosurface(void);
            r588_cs_invalid_iosurface();
        } else if (ctx->round == 589) {
            extern void r589_ave_kernel_fault(void);
            r589_ave_kernel_fault();
        } else if (ctx->round == 590) {
            extern void r590_jpeg_deep_probe(void);
            r590_jpeg_deep_probe();
        } else if (strcmp(round_str, "591") == 0) {
            extern void r591_iosurface_enumerate(void);
            r591_iosurface_enumerate();
        } else if (strcmp(round_str, "592") == 0) {
            extern void r592_iosurface_serialize_probe(void);
            r592_iosurface_serialize_probe();
        } else if (strcmp(round_str, "593") == 0) {
            extern void r593_iosurface_api_diagnostic(void);
            r593_iosurface_api_diagnostic();
        } else if (strcmp(round_str, "594") == 0) {
            extern void r594_iosurface_api_fuzz(void);
            r594_iosurface_api_fuzz();
        } else if (strcmp(round_str, "597") == 0) {
            extern void r597_memoryused_unbounded_write(void);
            r597_memoryused_unbounded_write();
        } else if (strcmp(round_str, "595") == 0) {
            extern void probe_parse_properties_overflows(void);
            probe_parse_properties_overflows();
        } else if (strcmp(round_str, "596") == 0) {
            extern void probe_compression_overflow(void);
            probe_compression_overflow();
        } else {
            r564_targeted_exploit();
        }
        if (g_log) { fclose(g_log); g_log = NULL; }
    } else {
        worker_thread(NULL);
    }

    snprintf(msg, sizeof(msg), "[bridge] round %s done\n", round_str);
    bridge_log(msg);

    g_swift_log_cb = NULL;
    free(ctx);
    return NULL;
}

static void run_one_round(int round, void (*log_callback)(const char *)) {
    open_crash_log();

    struct round_ctx *ctx = malloc(sizeof(*ctx));
    ctx->round = round;
    ctx->log_callback = log_callback;

    pthread_t tid;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    /* 256MB stack — worker_thread has massive stack frame from all rounds' locals */
    size_t desired_stack = 256 * 1024 * 1024;
    int sret = pthread_attr_setstacksize(&attr, desired_stack);
    if (sret != 0) {
        /* iOS may reject very large stacks — try smaller */
        desired_stack = 128 * 1024 * 1024;
        sret = pthread_attr_setstacksize(&attr, desired_stack);
        if (sret != 0) {
            desired_stack = 64 * 1024 * 1024;
            pthread_attr_setstacksize(&attr, desired_stack);
        }
    }
    char stackmsg[128];
    snprintf(stackmsg, sizeof(stackmsg), "[bridge] requested stack: %zu MB\n",
             desired_stack / (1024*1024));
    bridge_log(stackmsg);

    int rc = pthread_create(&tid, &attr, round_trampoline, ctx);
    pthread_attr_destroy(&attr);

    if (rc == 0) {
        snprintf(stackmsg, sizeof(stackmsg), "[bridge] pthread_create OK (rc=0)\n");
        bridge_log(stackmsg);
        pthread_join(tid, NULL);
    } else {
        snprintf(stackmsg, sizeof(stackmsg), "[bridge] pthread_create FAILED rc=%d\n", rc);
        bridge_log(stackmsg);
        free(ctx);
    }

    if (g_crash_fd >= 0) { close(g_crash_fd); g_crash_fd = -1; }
}

void run_ave_round(int round, void (*log_callback)(const char *)) {
    run_one_round(round, log_callback);
}

void run_ave_batch(const int *rounds, int count, void (*log_callback)(const char *)) {
    const char *home = getenv("HOME");
    if (!home) home = "/tmp";
    char path[512];
    snprintf(path, sizeof(path), "%s/Documents/auto_run_results.txt", home);
    g_batch_fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);

    char header[256];
    time_t now = time(NULL);
    snprintf(header, sizeof(header),
             "=== AUTO-RUN BATCH: %d rounds, started %s===\n\n",
             count, ctime(&now));
    batch_log_write(header);

    for (int i = 0; i < count; i++) {
        char msg[128];
        snprintf(msg, sizeof(msg),
                 "\n>>> AUTO-RUN [%d/%d]: Round %d <<<\n\n",
                 i + 1, count, rounds[i]);
        batch_log_write(msg);
        if (g_swift_log_cb) g_swift_log_cb(msg);

        run_one_round(rounds[i], log_callback);
    }

    batch_log_write("\n=== AUTO-RUN BATCH COMPLETE ===\n");
    if (g_batch_fd >= 0) { close(g_batch_fd); g_batch_fd = -1; }
}

static void *test_trampoline(void *arg) {
    void (*cb)(const char *) = (void (*)(const char *))arg;
    if (cb) {
        cb("[test] pthread running OK\n");
        cb("[test] bridge test PASSED\n");
    }
    return NULL;
}

void run_bridge_test(void (*log_callback)(const char *)) {
    if (log_callback) log_callback("[test] run_bridge_test called\n");
    pthread_t tid;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 8 * 1024 * 1024);
    int rc = pthread_create(&tid, &attr, test_trampoline, (void *)log_callback);
    pthread_attr_destroy(&attr);
    if (rc == 0) {
        pthread_join(tid, NULL);
        if (log_callback) log_callback("[test] done\n");
    } else {
        if (log_callback) log_callback("[test] FAILED\n");
    }
}
