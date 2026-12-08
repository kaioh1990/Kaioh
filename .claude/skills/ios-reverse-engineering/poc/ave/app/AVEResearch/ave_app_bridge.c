#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* These are declared non-static in ave_full_chain.c when APP_MODE is defined */
extern int g_main_argc;
extern char **g_main_argv;
extern void (*g_swift_log_cb)(const char *);
extern void *worker_thread(void *arg);

void run_ave_round(int round, void (*log_callback)(const char *)) {
    g_swift_log_cb = log_callback;

    char round_str[32];
    snprintf(round_str, sizeof(round_str), "%d", round);

    char *fake_argv[] = {"AVEResearch", round_str, NULL};

    g_main_argc = 2;
    g_main_argv = fake_argv;

    worker_thread(NULL);

    g_swift_log_cb = NULL;
}
