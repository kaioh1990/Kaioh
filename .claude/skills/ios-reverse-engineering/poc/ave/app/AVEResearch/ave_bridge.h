#ifndef ave_bridge_h
#define ave_bridge_h

#include <stdio.h>

void run_ave_round(int round, void (*log_callback)(const char *));
void run_ave_batch(const int *rounds, int count, void (*log_callback)(const char *));
void run_bridge_test(void (*log_callback)(const char *));

#endif
