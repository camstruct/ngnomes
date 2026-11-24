#include <stddef.h>
#include <stdint.h>
#include "rec.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    rec_parse(data, size);
    rec_legacy_parse(data, size);
    return 0;
}
