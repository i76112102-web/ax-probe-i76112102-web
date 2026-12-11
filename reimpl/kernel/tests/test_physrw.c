//
//  test_physrw.c
//  Host test for the physrw bounds model. Runs on macOS in CI:
//      clang -o test_physrw src/ax_physrw.c tests/test_physrw.c && ./test_physrw
//
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "ax_physrw.h"

static int gChecks;

#define CHECK(cond) do { \
    gChecks++; \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); \
        return 1; \
    } \
} while (0)

int main(void)
{
    static uint8_t fakeKernel[0x1000];
    memset(fakeKernel, 0xAA, sizeof(fakeKernel));

    ax_physrw_t rw;
    /* base = fakeKernel, offset = 0x100, max = 0x800 */
    ax_physrw_init(&rw, (uint64_t)(uintptr_t)fakeKernel, 0x100, 0x800, 0);
    CHECK(rw.ctx.base == (uint64_t)(uintptr_t)fakeKernel);
    CHECK(rw.ctx.offset == 0x100);
    CHECK(rw.ctx.max == 0x800);
    CHECK(rw.ctx.flags == 0);
    CHECK(rw.ops.kind == 2);

    /* round trip */
    uint64_t value = 0x1122334455667788ULL;
    CHECK(ax_physrw_write64(&rw, 0x10, value));
    uint64_t back = 0;
    CHECK(ax_physrw_read64(&rw, 0x10, &back));
    CHECK(back == value);
    /* landed at base + offset + addr */
    CHECK(*(uint64_t *)(void *)(fakeKernel + 0x100 + 0x10) == value);

    /* byte range */
    uint8_t buf[8];
    CHECK(ax_physrw_read(&rw, 0x10, buf, sizeof(buf)) == (int64_t)sizeof(buf));
    CHECK(memcmp(buf, &value, sizeof(buf)) == 0);

    /* boundary: addr + len == max is allowed */
    CHECK(ax_physrw_read(&rw, 0x7F8, buf, 8) == 8);
    /* boundary: addr + len == max + 1 is rejected */
    CHECK(ax_physrw_read(&rw, 0x7F8, buf, 9) == -1);
    /* overflow: addr + len wraps */
    CHECK(ax_physrw_read(&rw, UINT64_MAX - 3, buf, 8) == -1);
    /* zero length at the limit is fine */
    CHECK(ax_physrw_read(&rw, 0x800, buf, 0) == 0);

    /* read-only mapping rejects writes but allows reads */
    ax_physrw_init(&rw, (uint64_t)(uintptr_t)fakeKernel, 0, 0x800, AX_PHYSRW_FLAG_READONLY);
    CHECK(ax_physrw_write64(&rw, 0x10, 0) == false);
    CHECK(ax_physrw_read64(&rw, 0x10, &back) == true);

    /* NULL arguments */
    CHECK(ax_physrw_read(&rw, 0, NULL, 4) == -1);
    CHECK(ax_physrw_write(&rw, 0, NULL, 4) == -1);

    printf("test_physrw: %d checks passed\n", gChecks);
    return 0;
}
