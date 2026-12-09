#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <signal.h>
#include <unistd.h>
#include <fcntl.h>

extern int g_main_argc;
extern char **g_main_argv;
extern void (*g_swift_log_cb)(const char *);
extern void *worker_thread(void *arg);

struct round_ctx {
    int round;
    void (*log_callback)(const char *);
};

static int g_crash_fd = -1;
static char g_crash_log_path[512] = {0};

static void crash_log_write(const char *msg) {
    if (g_crash_fd >= 0) {
        write(g_crash_fd, msg, strlen(msg));
        fsync(g_crash_fd);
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
    crash_log_write("[CRASH] worker_thread died\n");
    signal(sig, SIG_DFL);
    raise(sig);
}

static void open_crash_log(void) {
    const char *home = getenv("HOME");
    if (!home) home = "/tmp";
    snprintf(g_crash_log_path, sizeof(g_crash_log_path),
             "%s/Documents/bridge_crash.log", home);
    g_crash_fd = open(g_crash_log_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
}

static void bridge_log(const char *msg) {
    crash_log_write(msg);
    if (g_swift_log_cb) g_swift_log_cb(msg);
}

/*
 * Map from numeric round IDs used by the UI to the (mode, rounds) pair
 * that worker_thread's dispatch expects.
 *
 * worker_thread dispatches first on strcmp(argv[1], mode_string), then
 * within mode "iosurface_sel17" it uses atoi(argv[2]) as a numeric
 * round selector (999, 1000, 500, etc.).
 *
 * Named modes (quick, standard, full, etc.) use argv[1] directly.
 */
static const char *mode_for_round(int round) {
    switch (round) {
        case 999: case 1000: case 500: case 516: case 532: case 522:
        case 531: case 517: case 534: case 551: case 552: case 553:
        case 554: case 518: case 520: case 540: case 541: case 547:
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

    bridge_log("[bridge] thread alive, crash handlers installed\n");

    char round_str[32];
    snprintf(round_str, sizeof(round_str), "%d", ctx->round);

    const char *mode = mode_for_round(ctx->round);
    if (mode) {
        char *fake_argv[] = {"AVEResearch", (char *)mode, round_str, NULL};
        g_main_argc = 3;
        g_main_argv = fake_argv;
        char msg[128];
        snprintf(msg, sizeof(msg),
                 "[bridge] argv: ['%s', '%s', '%s']\n",
                 fake_argv[0], fake_argv[1], fake_argv[2]);
        bridge_log(msg);
    } else {
        char *fake_argv[] = {"AVEResearch", round_str, NULL};
        g_main_argc = 2;
        g_main_argv = fake_argv;
        char msg[128];
        snprintf(msg, sizeof(msg),
                 "[bridge] argv: ['%s', '%s'] (direct mode)\n",
                 fake_argv[0], fake_argv[1]);
        bridge_log(msg);
    }

    bridge_log("[bridge] >>> entering worker_thread NOW <<<\n");
    worker_thread(NULL);
    bridge_log("[bridge] worker_thread returned OK\n");

    g_swift_log_cb = NULL;
    free(ctx);
    return NULL;
}

void run_ave_round(int round, void (*log_callback)(const char *)) {
    open_crash_log();

    struct round_ctx *ctx = malloc(sizeof(*ctx));
    ctx->round = round;
    ctx->log_callback = log_callback;

    char msg[128];
    snprintf(msg, sizeof(msg), "[bridge] run_ave_round(%d) starting\n", round);
    bridge_log(msg);

    pthread_t tid;
    pthread_attr_t attr;
    pthread_attr_init(&attr);

    size_t stack_sizes[] = {
        64 * 1024 * 1024,
        32 * 1024 * 1024,
        16 * 1024 * 1024,
         8 * 1024 * 1024,
    };
    int created = 0;
    for (int i = 0; i < 4; i++) {
        pthread_attr_setstacksize(&attr, stack_sizes[i]);
        int rc = pthread_create(&tid, &attr, round_trampoline, ctx);
        if (rc == 0) {
            snprintf(msg, sizeof(msg), "[bridge] pthread OK: %zuMB stack\n",
                     stack_sizes[i] / (1024 * 1024));
            bridge_log(msg);
            created = 1;
            break;
        }
        snprintf(msg, sizeof(msg), "[bridge] pthread FAIL %zuMB rc=%d\n",
                 stack_sizes[i] / (1024 * 1024), rc);
        bridge_log(msg);
    }

    pthread_attr_destroy(&attr);

    if (created) {
        pthread_join(tid, NULL);
        bridge_log("[bridge] thread joined, done\n");
    } else {
        bridge_log("[bridge] ALL pthread_create failed!\n");
        free(ctx);
    }

    if (g_crash_fd >= 0) { close(g_crash_fd); g_crash_fd = -1; }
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
        if (log_callback) log_callback("[test] pthread_create succeeded\n");
        pthread_join(tid, NULL);
        if (log_callback) log_callback("[test] done\n");
    } else {
        if (log_callback) log_callback("[test] FAILED\n");
    }
}
