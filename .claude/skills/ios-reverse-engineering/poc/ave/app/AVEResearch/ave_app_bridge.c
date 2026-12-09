#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>

extern int g_main_argc;
extern char **g_main_argv;
extern void (*g_swift_log_cb)(const char *);
extern void *worker_thread(void *arg);

struct round_ctx {
    int round;
    void (*log_callback)(const char *);
};

static void *round_trampoline(void *arg) {
    struct round_ctx *ctx = (struct round_ctx *)arg;

    g_swift_log_cb = ctx->log_callback;

    if (ctx->log_callback) {
        ctx->log_callback("[bridge] thread started, entering worker_thread\n");
    }

    char round_str[32];
    snprintf(round_str, sizeof(round_str), "%d", ctx->round);

    char *fake_argv[] = {"AVEResearch", round_str, NULL};
    g_main_argc = 2;
    g_main_argv = fake_argv;

    worker_thread(NULL);

    g_swift_log_cb = NULL;
    free(ctx);
    return NULL;
}

void run_ave_round(int round, void (*log_callback)(const char *)) {
    struct round_ctx *ctx = malloc(sizeof(*ctx));
    ctx->round = round;
    ctx->log_callback = log_callback;

    if (log_callback) {
        log_callback("[bridge] run_ave_round called, creating thread...\n");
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
