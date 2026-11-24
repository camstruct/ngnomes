#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include "rec.h"

/* The project's own harness. Its initializer appends options to the
 * argument list it is given, as some do to set a dictionary or a limit. */
int LLVMFuzzerInitialize(int *argc, char ***argv) {
    static char *args[64];
    int n = *argc < 60 ? *argc : 60;
    for (int i = 0; i < n; i++)
        args[i] = (*argv)[i];
    args[n] = (char *)"-seed=4242";
    args[n + 1] = (char *)"-runs=7";
    args[n + 2] = NULL;
    *argc = n + 2;
    *argv = args;
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    rec_parse(data, size);
    return 0;
}
