//
//  ax_physrw.c
//  M011 step 1 — physical read/write over a mapped kernel region.
//
//  read (0x100aef07c):
//      if (addr + len > ctx->max)  { log("cannot read %zx bytes at %llx,
//                                    maximum is %zx."); return -1; }
//      memcpy(dst, ctx->base + ctx->offset + addr, len);
//      return len;
//
//  write (0x100aef14c): same bounds check, plus
//      if (ctx->flags & 1) return -1;              // read-only mapping
//      memcpy(ctx->base + ctx->offset + addr, src, len);
//      return len;
//
#include "ax_physrw.h"

#include <string.h>

void ax_physrw_init(ax_physrw_t *rw, uint64_t base, uint32_t offset,
                    uint64_t max, uint32_t flags)
{
    if (!rw) {
        return;
    }
    memset(rw, 0, sizeof(*rw));
    rw->ctx.base = base;
    rw->ctx.offset = offset;
    rw->ctx.max = max;
    rw->ctx.flags = flags;
    rw->ops.kind = 2; /* [ctx+8] = 2 in 0x100aeef10 */
}

static inline bool ax_physrw_in_range(const ax_physrw_ctx_t *ctx, uint64_t addr, size_t len)
{
    /* Overflow-safe: addr + len must not wrap and must stay <= max. */
    if (len > UINT64_MAX - addr) {
        return false;
    }
    return (addr + (uint64_t)len) <= ctx->max;
}

int64_t ax_physrw_read(ax_physrw_t *rw, uint64_t addr, void *dst, size_t len)
{
    if (!rw || !dst) {
        return -1;
    }
    if (!ax_physrw_in_range(&rw->ctx, addr, len)) {
        return -1;
    }
    const uint8_t *src = (const uint8_t *)(uintptr_t)(rw->ctx.base + rw->ctx.offset + addr);
    memcpy(dst, src, len);
    return (int64_t)len;
}

int64_t ax_physrw_write(ax_physrw_t *rw, uint64_t addr, const void *src, size_t len)
{
    if (!rw || !src) {
        return -1;
    }
    if (rw->ctx.flags & AX_PHYSRW_FLAG_READONLY) {
        return -1;
    }
    if (!ax_physrw_in_range(&rw->ctx, addr, len)) {
        return -1;
    }
    uint8_t *dst = (uint8_t *)(uintptr_t)(rw->ctx.base + rw->ctx.offset + addr);
    memcpy(dst, src, len);
    return (int64_t)len;
}

bool ax_physrw_read64(ax_physrw_t *rw, uint64_t addr, uint64_t *out)
{
    return ax_physrw_read(rw, addr, out, sizeof(*out)) == (int64_t)sizeof(*out);
}

bool ax_physrw_write64(ax_physrw_t *rw, uint64_t addr, uint64_t value)
{
    return ax_physrw_write(rw, addr, &value, sizeof(value)) == (int64_t)sizeof(value);
}
