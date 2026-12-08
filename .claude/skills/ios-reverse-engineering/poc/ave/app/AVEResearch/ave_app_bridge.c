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

    pthread_t tid;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 16 * 1024 * 1024);

    pthread_create(&tid, &attr, round_trampoline, ctx);
    pthread_attr_destroy(&attr);

    pthread_join(tid, NULL);
}
