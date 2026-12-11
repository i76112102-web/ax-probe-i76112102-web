//
//  ax_kernel_dump.c
//  M010 acceptance harness: start XPF on a kernelcache, register the two AX
//  items, then resolve every name in kAXSymbolNames and print the result.
//
//  Build (macOS):
//    clang -I reimpl/kernel/include -I $XPF/src -I $CHOMA/include -I $IMG4 \
//          -DUSE_COMMONCRYPTO -DUSE_LIBCOMPRESSION -DiOS10 -DDER_MULTIBYTE_TAGS=1 \
//          -DDER_TAG_SIZE=8 -D__unused=__attribute__((unused)) \
//          -o ax_kernel_dump tools/ax_kernel_dump.c src/ax_kernel.c src/ax_xpf_ext.c \
//          -L $XPF/output/macos -lxpf -Wl,-rpath,$XPF/output/macos
//
//  Usage:
//    ./ax_kernel_dump <kernelcache>            # exit 0 when >= 70 resolve
//
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ax_kernel.h"

/* stderr progress exists so a crash still tells us which symbol killed the
 * process: stdout is a pipe in CI and therefore fully buffered, so anything
 * printed before a segfault would be lost. */
static void phase(const char *fmt, const char *arg)
{
    fprintf(stderr, "[ax] ");
    fprintf(stderr, fmt, arg ? arg : "");
    fprintf(stderr, "\n");
    fflush(stderr);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);

    if (argc < 2) {
        fprintf(stderr, "usage: %s <kernelcache> [sptm] [txm]\n", argv[0]);
        return 2;
    }

    phase("start %s", argv[1]);
    if (argc >= 3) {
        phase("sptm %s", argv[2]);
    }
    if (argc >= 4) {
        phase("txm %s", argv[3]);
    }
    int r = ax_kernel_start_ex(argv[1], argc >= 3 ? argv[2] : NULL, argc >= 4 ? argv[3] : NULL);
    if (r != 0) {
        printf("ax_kernel_start failed (%d): %s\n", r, ax_kernel_last_error());
        return 1;
    }
    phase("started, base=%s", "ok");

    uint32_t n = ax_kernel_metric_count();
    ax_symbol_value_t *vals = calloc(n, sizeof(*vals));
    if (!vals) {
        return 1;
    }

    phase("resolving set metrics", NULL);
    uint32_t got = 0;
    for (uint32_t i = 0; i < n; i++) {
        const char *name = ax_kernel_metric_name(i);
        fprintf(stderr, "[ax] -> %s\n", name);
        fflush(stderr);
        uint64_t v = ax_kernel_resolve(name);
        vals[i].name = name;
        vals[i].value = v;
        vals[i].resolved = v != 0;
        got = i + 1;
    }

    int ok = 0;
    for (uint32_t i = 0; i < got; i++) {
        printf("%s 0x%016llx %s\n",
               vals[i].resolved ? "OK  " : "MISS",
               (unsigned long long)vals[i].value,
               vals[i].name);
        if (vals[i].resolved) {
            ok++;
        }
    }

    phase("sets", NULL);
    ax_set_status_t sets[32];
    uint32_t setCount = ax_kernel_set_status(sets, 32);
    for (uint32_t i = 0; i < setCount; i++) {
        printf("SET %-14s supported=%d %u/%u%s%s\n",
               sets[i].setName, sets[i].supported,
               sets[i].resolvedCount, sets[i].metricCount,
               sets[i].firstMissing ? " missing=" : "",
               sets[i].firstMissing ? sets[i].firstMissing : "");
    }

    printf("SUMMARY %d/%u resolved\n", ok, got);
    printf("REGISTRY %u registered names, %u unique set metrics\n",
           ax_kernel_symbol_count(), n);
    phase("done", NULL);
    free(vals);
    ax_kernel_stop();
    return ok >= 70 ? 0 : 1;
}
