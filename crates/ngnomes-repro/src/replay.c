/* nGnomes replay main: reads one input from a hex file and hands its bytes
 * to the fuzz harness once, in a heap block of exactly their size, as
 * libFuzzer hands them over. Fixed text, compiled as C or as C++. */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
/* A project harness's own initializer, as its builds rename it. */
int ngnomes_harness_init(int *argc, char ***argv) __attribute__((weak));
/* What a project harness's custom mutator calls, as its builds rename it;
 * nothing calls the mutator here. */
__attribute__((weak)) size_t ngnomes_unused_mutate(uint8_t *data, size_t size, size_t max_size) {
    (void)data;
    (void)max_size;
    return size;
}
#ifdef __cplusplus
}
#endif

/* The initializer's own argument list: the program's name, nothing else. */
static int ngnomes_argc = 1;
static char *ngnomes_argv[2];
static char **ngnomes_args = ngnomes_argv;

static int ngnomes_digit(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s INPUT.hex\n", argv[0]);
        return 2;
    }
    if (ngnomes_harness_init) {
        ngnomes_argv[0] = argv[0];
        ngnomes_argv[1] = NULL;
        ngnomes_harness_init(&ngnomes_argc, &ngnomes_args);
    }
    FILE *f = fopen(argv[1], "r");
    if (!f) {
        perror(argv[1]);
        return 2;
    }
    /* Hex digits; blanks between them, and lines whose first character
     * that is not blank is `#`, are not the input's. */
    size_t cap = 4096, n = 0;
    unsigned char *buf = (unsigned char *)malloc(cap);
    int c, high = -1, line_start = 1, bad = 0;
    while (buf && (c = fgetc(f)) != EOF) {
        if (c == '\n') {
            line_start = 1;
            continue;
        }
        if (c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v') continue;
        if (line_start && c == '#') {
            while ((c = fgetc(f)) != EOF && c != '\n') {
            }
            continue;
        }
        line_start = 0;
        int v = ngnomes_digit(c);
        if (v < 0) {
            bad = 1;
            break;
        }
        if (high < 0) {
            high = v;
            continue;
        }
        if (n == cap) {
            unsigned char *grown = (unsigned char *)realloc(buf, cap * 2);
            if (!grown) {
                free(buf);
                buf = NULL;
                break;
            }
            buf = grown;
            cap *= 2;
        }
        buf[n++] = (unsigned char)(high << 4 | v);
        high = -1;
    }
    fclose(f);
    if (!buf || bad || high >= 0) {
        fprintf(stderr, "replay: %s is not an even number of hex digits\n", argv[1]);
        free(buf);
        return 2;
    }
    unsigned char *data = (unsigned char *)malloc(n);
    if (!data && n == 0) data = (unsigned char *)malloc(1);
    if (!data) {
        free(buf);
        return 2;
    }
    if (n) memcpy(data, buf, n);
    free(buf);
    LLVMFuzzerTestOneInput(data, n);
    free(data);
    fprintf(stderr, "replay: %zu byte(s) from %s\n", n, argv[1]);
    return 0;
}
