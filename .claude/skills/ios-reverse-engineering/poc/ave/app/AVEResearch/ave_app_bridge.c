#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <signal.h>
#include <execinfo.h>

extern int g_main_argc;
extern char **g_main_argv;
extern void (*g_swift_log_cb)(const char *);
extern void *worker_thread(void *arg);

struct round_ctx {
    int round;
    void (*log_callback)(const char *);
};

static volatile sig_atomic_t g_crashed = 0;

static void crash_handler(int sig) {
    g_crashed = sig;
    /* Write directly to the Swift log if available */
    if (g_swift_log_cb) {
        const char *name = "UNKNOWN";
        switch (sig) {
            case SIGSEGV: name = "SIGSEGV"; break;
            case SIGBUS:  name = "SIGBUS"; break;
            case SIGABRT: name = "SIGABRT"; break;
            case SIGFPE:  name = "SIGFPE"; break;
            case SIGILL:  name = "SIGILL"; break;
        }
        char msg[256];
        snprintf(msg, sizeof(msg), "\n[CRASH] Signal %d (%s) caught!\n", sig, name);
        g_swift_log_cb(msg);

        /* Try to get a backtrace */
        void *bt[32];
        int count = backtrace(bt, 32);
        char **syms = backtrace_symbols(bt, count);
        if (syms) {
            for (int i = 0; i < count && i < 15; i++) {
                char line[512];
                snprintf(line, sizeof(line), "[CRASH]   %s\n", syms[i]);
                g_swift_log_cb(line);
            }
            free(syms);
        }
    }
    /* Re-raise to get the default crash behavior */
    signal(sig, SIG_DFL);
    raise(sig);
}

static void install_crash_handlers(void) {
    signal(SIGSEGV, crash_handler);
    signal(SIGBUS, crash_handler);
    signal(SIGABRT, crash_handler);
    signal(SIGFPE, crash_handler);
    signal(SIGILL, crash_handler);
}

static void *round_trampoline(void *arg) {
    struct round_ctx *ctx = (struct round_ctx *)arg;

    g_swift_log_cb = ctx->log_callback;
    install_crash_handlers();

    if (ctx->log_callback) {
        ctx->log_callback("[bridge] thread started, installing crash handlers\n");
        ctx->log_callback("[bridge] entering worker_thread NOW\n");
    }

    char round_str[32];
    snprintf(round_str, sizeof(round_str), "%d", ctx->round);

    char *fake_argv[] = {"AVEResearch", round_str, NULL};
    g_main_argc = 2;
    g_main_argv = fake_argv;

    worker_thread(NULL);

    if (ctx->log_callback) {
        ctx->log_callback("[bridge] worker_thread returned normally\n");
    }

    g_swift_log_cb = NULL;
    free(ctx);
    return NULL;
}

void run_ave_round(int round, void (*log_callback)(const char *)) {
    struct round_ctx *ctx = malloc(sizeof(*ctx));
    ctx->round = round;
    ctx->log_callback = log_callback;

    if (log_callback) {
        char msg[128];
        snprintf(msg, sizeof(msg), "[bridge] run_ave_round(%d) called, creating thread...\n", round);
        log_callback(msg);
    }

    pthread_t tid;
    pthread_attr_t attr;
    pthread_attr_init(&attr);

    /* Try progressively smaller stacks until one works */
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
            if (log_callback) {
                char msg[128];
                snprintf(msg, sizeof(msg), "[bridge] thread created with %zu MB stack\n",
                         stack_sizes[i] / (1024 * 1024));
                log_callback(msg);
            }
            created = 1;
            break;
        }
        if (log_callback) {
            char msg[128];
            snprintf(msg, sizeof(msg), "[bridge] pthread_create failed with %zuMB (rc=%d), trying smaller\n",
                     stack_sizes[i] / (1024 * 1024), rc);
            log_callback(msg);
        }
    }

    pthread_attr_destroy(&attr);

    if (created) {
        pthread_join(tid, NULL);
    } else {
        if (log_callback) {
            log_callback("[bridge] ERROR: all pthread_create attempts failed!\n");
        }
        free(ctx);
    }
}

static void *test_trampoline(void *arg) {
    void (*cb)(const char *) = (void (*)(const char *))arg;
    if (cb) {
        cb("[test] pthread running OK on dedicated thread\n");
        char msg[256];
        pthread_attr_t a;
        size_t ss = 0;
        pthread_attr_init(&a);
        pthread_attr_getstacksize(&a, &ss);
        snprintf(msg, sizeof(msg), "[test] default stack size: %zu bytes (%zu KB)\n", ss, ss/1024);
        cb(msg);
        pthread_attr_destroy(&a);
        cb("[test] bridge test PASSED - no worker_thread called\n");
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
        if (log_callback) log_callback("[test] pthread_create succeeded, joining...\n");
        pthread_join(tid, NULL);
        if (log_callback) log_callback("[test] thread joined, test complete\n");
    } else {
        char msg[128];
        snprintf(msg, sizeof(msg), "[test] pthread_create FAILED rc=%d\n", rc);
        if (log_callback) log_callback(msg);
    }
}
