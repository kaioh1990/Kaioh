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

/* File-based crash log that survives process death */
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

static void *round_trampoline(void *arg) {
    struct round_ctx *ctx = (struct round_ctx *)arg;

    g_swift_log_cb = ctx->log_callback;

    signal(SIGSEGV, crash_handler);
    signal(SIGBUS, crash_handler);
    signal(SIGABRT, crash_handler);

    bridge_log("[bridge] thread alive, crash handlers installed\n");

    char round_str[32];
    snprintf(round_str, sizeof(round_str), "%d", ctx->round);

    char *fake_argv[] = {"AVEResearch", round_str, NULL};
    g_main_argc = 2;
    g_main_argv = fake_argv;

    char msg[128];
    snprintf(msg, sizeof(msg), "[bridge] calling worker_thread with argv[1]='%s'\n", round_str);
    bridge_log(msg);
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
