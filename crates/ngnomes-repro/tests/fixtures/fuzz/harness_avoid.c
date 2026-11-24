#include <stddef.h>
#include <stdint.h>
#include "rec.h"

/* Records that start with X take another path; this one keeps off it. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size > 0 && data[0] == 'X')
        return 0;
    rec_parse(data, size);
    rec_legacy_parse(data, size);
    return 0;
}
