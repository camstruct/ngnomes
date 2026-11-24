/* nGnomes campaign initializer, compiled apart from the harness so the
 * harness's renames never reach it. libFuzzer calls LLVMFuzzerInitialize
 * with the argument list it then parses; a project harness's own
 * initializer, renamed in its builds, is called here with an argument
 * list of its own, which libFuzzer never reads. Fixed text. */
#undef LLVMFuzzerInitialize
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif
int ngnomes_harness_init(int *argc, char ***argv) __attribute__((weak));
/* What a project harness's custom mutator calls, as its builds rename it;
 * libFuzzer never calls the renamed mutator. */
__attribute__((weak)) size_t ngnomes_unused_mutate(uint8_t *data, size_t size, size_t max_size) {
    (void)data;
    (void)max_size;
    return size;
}

/* The initializer's own argument list: the program's name, nothing else. */
static int ngnomes_argc = 1;
static char *ngnomes_argv[2];
static char **ngnomes_args = ngnomes_argv;

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc;
    if (ngnomes_harness_init) {
        ngnomes_argv[0] = (*argv)[0];
        ngnomes_argv[1] = NULL;
        ngnomes_harness_init(&ngnomes_argc, &ngnomes_args);
    }
    return 0;
}
#ifdef __cplusplus
}
#endif
