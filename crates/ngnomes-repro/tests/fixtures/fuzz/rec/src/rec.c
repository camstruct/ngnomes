#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "rec.h"

static int rec_body(const unsigned char *buf, size_t n) {
    size_t len = buf[3];
    size_t cap = buf[4];
    unsigned char *out = malloc(cap ? cap : 1);
    if (!out)
        return -1;
    if (len > n - 5)
        len = n - 5;
    memcpy(out, buf + 5, len);
    int first = out[0];
    free(out);
    return first;
}

/* A blob: a 4-byte length the code allocates, and whose failure it handles. */
static int rec_blob(const unsigned char *buf, size_t n) {
    if (n < 9)
        return -1;
    uint32_t len = (uint32_t)buf[5] << 24 | (uint32_t)buf[6] << 16 | (uint32_t)buf[7] << 8 | buf[8];
    unsigned char *blob = malloc(len ? len : 1);
    if (!blob)
        return -1;
    size_t have = n - 9 < len ? n - 9 : len;
    memcpy(blob, buf + 9, have);
    blob[len ? len - 1 : 0] = 0;
    int first = blob[0];
    free(blob);
    return first;
}

/* Another defect, shallow: a signed overflow when a record starts with X. */
int rec_other(const unsigned char *buf, size_t n) {
    if (n >= 2 && buf[0] == 'X') {
        int a = 0x7fffffff;
        a += buf[1];
        return a;
    }
    return 0;
}

int rec_parse(const unsigned char *buf, size_t n) {
    if (n >= 1 && buf[0] == 'X')
        return rec_other(buf, n);
    if (n < 5 || memcmp(buf, "REC", 3) != 0)
        return -1;
    if (buf[3] == 0xff)
        return rec_blob(buf, n);
    return rec_body(buf, n);
}

int rec_unused(int x) {
    return x * 3 + 1;
}
