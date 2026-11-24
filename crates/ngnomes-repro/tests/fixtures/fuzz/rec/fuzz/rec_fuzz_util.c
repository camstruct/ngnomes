#include <stddef.h>
#include "rec.h"

/* What the project's fuzz harnesses share. */
int rec_fuzz_parse_twice(const unsigned char *data, size_t size) {
    return rec_parse(data, size) + rec_parse(data, size);
}
