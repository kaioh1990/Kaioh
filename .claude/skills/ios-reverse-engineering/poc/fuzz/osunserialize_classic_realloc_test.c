/*
 * osunserialize_classic_realloc_test.c
 *
 * Demonstrates heap buffer overflow in OSUnserialize "classic" parser's
 * <data> hex processing. The realloc never grows the buffer because
 * buflen is never updated after the initial allocation.
 *
 * Build (macOS arm64e with ASan):
 *   /opt/homebrew/opt/llvm/bin/clang -g -O1 -fsanitize=address \
 *     -o osunserialize_classic_realloc_test osunserialize_classic_realloc_test.c
 *
 * Expected: ASan reports heap-buffer-overflow on the 4097th byte written
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <ctype.h>

#define OSDATA_ALLOC_SIZE 4096

/* Minimal reproduction of the vulnerable code from
 * xnu/libkern/c++/OSUnserialize.y lines ~413-467 */

static const char *parseBuffer;
static int parseBufferIndex;

static int nextChar(void) {
    int c = parseBuffer[parseBufferIndex];
    if (c) parseBufferIndex++;
    return c;
}

/* In release kernels, assert() compiles to nothing */
#ifdef NDEBUG
#undef assert
#define assert(x) ((void)0)
#endif

static int test_data_parsing(const char *input) {
    parseBuffer = input;
    parseBufferIndex = 0;

    int c = nextChar(); // should be '<'
    if (c != '<') return -1;

    unsigned char *d, *start, *lastStart;
    size_t buflen = OSDATA_ALLOC_SIZE;
    start = lastStart = d = (unsigned char *)malloc(buflen);
    if (!start) return -1;

    c = nextChar(); // skip over '<'
    while (c != 0 && c != '>') {
        if (isspace(c)) { while ((c = nextChar()) != 0 && isspace(c)) {}; }
        if (c == '\n') { c = nextChar(); continue; }

        // get high nibble
        if (!isxdigit(c)) break;
        if (isdigit(c)) {
            *d = (c - '0') << 4;
        } else {
            *d = (0xa + (tolower(c) - 'a')) << 4;
        }

        // get low nibble
        c = nextChar();
        if (!isxdigit(c)) break;
        if (isdigit(c)) {
            *d |= c - '0';
        } else {
            *d |= 0xa + (tolower(c) - 'a');
        }

        d++;

        /* BUG: buflen is never updated, so realloc(start, oldsize, buflen)
         * either does nothing (first time: oldsize == buflen == 4096)
         * or SHRINKS the buffer (subsequent times: oldsize > buflen).
         * Then d = start + oldsize points past the allocation. */
        if ((d - lastStart) >= OSDATA_ALLOC_SIZE) {
            int oldsize = (int)(d - start);
            /* In debug kernel this fires on second trigger;
             * in release kernel it's compiled out */
            assert(buflen == (size_t)oldsize);
            printf("[realloc] oldsize=%d, buflen=%zu -> realloc is %s\n",
                   oldsize, buflen,
                   (size_t)oldsize == buflen ? "NO-OP" : "SHRINK!");
            start = (unsigned char *)realloc(start, oldsize);
            if (!start) return -1;
            d = lastStart = start + oldsize;
            printf("[realloc] d now at offset %d, buffer is %zu bytes -> %s\n",
                   oldsize, buflen,
                   (size_t)oldsize > buflen ? "OOB!" : "ok");
        }
        c = nextChar();
    }

    int size = (int)(d - start);
    printf("Parsed %d data bytes from input\n", size);
    free(start);
    return size;
}

int main(void) {
    /* Generate input: <AABBCCDD...> with >4096 hex byte pairs
     * to trigger the realloc bug */
    int num_bytes = 5000; // well past 4096
    int input_len = 1 + (num_bytes * 2) + 1 + 1; // < + hex + > + NUL
    char *input = malloc(input_len);
    if (!input) { perror("malloc"); return 1; }

    int pos = 0;
    input[pos++] = '<';
    for (int i = 0; i < num_bytes; i++) {
        input[pos++] = "0123456789abcdef"[(i >> 4) & 0xf];
        input[pos++] = "0123456789abcdef"[i & 0xf];
    }
    input[pos++] = '>';
    input[pos] = '\0';

    printf("Input: %d hex byte-pairs (%d bytes of data)\n", num_bytes, num_bytes);
    printf("Buffer size: %d (never grows past this)\n", OSDATA_ALLOC_SIZE);
    printf("Expected: heap-buffer-overflow after byte %d\n\n", OSDATA_ALLOC_SIZE);

    test_data_parsing(input);

    free(input);
    return 0;
}
