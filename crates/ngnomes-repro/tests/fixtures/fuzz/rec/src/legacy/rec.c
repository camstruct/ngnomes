#include "rec.h"

/* The legacy format's body: a static of the same name as the new one's. */
static int rec_body(const unsigned char *buf, size_t n) {
    int sum = 0;
    for (size_t i = 0; i < n && i < 8; i++)
        sum += buf[i];
    return sum;
}

int rec_legacy_parse(const unsigned char *buf, size_t n) {
    if (n < 2 || buf[0] != 'L')
        return -1;
    return rec_body(buf + 1, n - 1);
}
