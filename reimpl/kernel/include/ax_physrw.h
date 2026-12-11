//
//  ax_physrw.h
//  M011 step 1 — physical memory read/write primitive.
//
//  Reconstructed from Tips:
//    ctx ctor   0x100aeee04   new(0x58) + new(0x20)
//    ops table  0x100aeef10   9 function pointers at +0x10 .. +0x50
//    read       0x100aef07c
//    write      0x100aef14c
//
//  ctx layout (0x20 bytes), proven by the read body:
//    +0x00  u64 base     mapping base
//    +0x08  u32 flags    bit0 = read-only
//    +0x10  u32 offset   added to base
//    +0x18  u64 max      highest valid (addr + len)
//
#ifndef AX_PHYSRW_H
#define AX_PHYSRW_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint64_t base;
    uint32_t flags;
    uint32_t reserved;
    uint32_t offset;
    uint32_t pad;
    uint64_t max;
} ax_physrw_ctx_t;

enum {
    AX_PHYSRW_FLAG_READONLY = 1u << 0,
};

/* 9 slots of the ops table at 0x100aeef10 (0x58-byte object). */
typedef struct {
    uint32_t kind;                 /* +0x08 = 2 in the original */
    void *read;                    /* +0x10 = 0x100aef07c */
    void *write;                   /* +0x18 = 0x100aef14c */
    void *fn20;                    /* +0x20 = 0x100aef2cc */
    void *fn28;                    /* +0x28 = 0x100aef300 */
    void *fn30;                    /* +0x30 = 0x100aef330 */
    void *fn38;                    /* +0x38 = 0x100aef388 */
    void *fn40;                    /* +0x40 = 0x100aef578 */
    void *fn48;                    /* +0x48 = 0x100aef494 */
    void *fn50;                    /* +0x50 = 0x100aef004 */
} ax_physrw_ops_t;

typedef struct {
    ax_physrw_ctx_t ctx;
    ax_physrw_ops_t ops;
} ax_physrw_t;

/* Mirrors 0x100aeee04: base/offset/max + flags. */
void ax_physrw_init(ax_physrw_t *rw, uint64_t base, uint32_t offset,
                    uint64_t max, uint32_t flags);

/* Mirrors 0x100aef07c. Returns bytes copied, or -1 on bounds violation. */
int64_t ax_physrw_read(ax_physrw_t *rw, uint64_t addr, void *dst, size_t len);

/* Mirrors 0x100aef14c. Returns bytes copied, or -1 on bounds/read-only. */
int64_t ax_physrw_write(ax_physrw_t *rw, uint64_t addr, const void *src, size_t len);

/* Convenience wrappers used by the kcall layer. */
bool ax_physrw_read64(ax_physrw_t *rw, uint64_t addr, uint64_t *out);
bool ax_physrw_write64(ax_physrw_t *rw, uint64_t addr, uint64_t value);

#ifdef __cplusplus
}
#endif

#endif /* AX_PHYSRW_H */
