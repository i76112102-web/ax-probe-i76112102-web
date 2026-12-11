//
//  ax_kernel.h
//  AX Pro Max reimplementation — M010 (kernelcache -> XPF symbol resolution)
//
//  Mirrors the original pipeline:
//    libgrabkernel2  ->  kernelcache file
//    XPF             ->  81 registered items (73 from upstream + 2 AX extensions)
//    13 capability sets (__DATA 0x10105b590) -> offset dictionary
//
#ifndef AX_KERNEL_H
#define AX_KERNEL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    const char *name;
    uint64_t descriptorVA;      /* __DATA address of the descriptor in Tips */
    const char *const *metrics; /* NULL-terminated symbol name array */
    uint32_t metricCount;
} ax_set_desc_t;

typedef struct {
    const char *name;
    uint64_t resolverVA;        /* resolver function VA in Tips */
    uint64_t registerVA;        /* xpf_item_register call site VA */
} ax_symbol_site_t;

typedef struct {
    const char *name;
    uint64_t value;
    bool resolved;
} ax_symbol_value_t;

typedef struct {
    const char *setName;
    bool supported;             /* XPFSet.supported() result */
    uint32_t metricCount;
    uint32_t registeredCount;   /* metrics XPF actually has a finder for */
    uint32_t resolvedCount;     /* registered metrics that returned non-zero */
    uint32_t unregisteredCount; /* metrics upstream XPF never registers here */
    const char *firstMissing;   /* NULL when resolvedCount == registeredCount */
} ax_set_status_t;

enum {
    AX_KERNEL_OK = 0,
    AX_KERNEL_ERR_OPEN = -1,
    AX_KERNEL_ERR_PARSE = -2,
    AX_KERNEL_ERR_BASE = -3,
    AX_KERNEL_ERR_ARG = -4,
};

/* Start XPF on a kernelcache file (raw or IM4P/LZSS; XPF decompresses itself). */
int ax_kernel_start(const char *kernelcachePath);

/* Same, but with the SPTM / TXM images the original also pulls out of the IPSW
 * (libgrabkernel2 BuildIdentities: Ap,SecurePageTableMonitor -> sptm.im4p and
 * Ap,TrustedExecutionMonitor -> txm.im4p). Without sptm, XPF takes the legacy
 * PPL path, which needs a __PPLTEXT segment that SPTM kernels do not have. */
int ax_kernel_start_ex(const char *kernelcachePath, const char *sptmPath, const char *txmPath);

/* Register the two AX-only items and verify the base set resolved. */
int ax_kernel_assemble(void);

void ax_kernel_stop(void);

bool ax_kernel_set_supported(const char *setName);
uint64_t ax_kernel_resolve(const char *symbolName);

uint32_t ax_kernel_symbol_count(void);
const char *const *ax_kernel_symbol_names(void);

/* Unique metric names across the 13 capability sets, in set order. This is
 * exactly what 0x100b0a380 iterates; the registry above also contains names
 * AX registers but never resolves (upstream XPF registers 100, AX keeps 78). */
uint32_t ax_kernel_metric_count(void);
const char *ax_kernel_metric_name(uint32_t index);

/* True when XPF has a registered finder for `symbolName`. Upstream registers a
 * different item set depending on arm64e/SPTM, so on an SPTM kernel some of the
 * names AX asks for simply have no finder at all. */
bool ax_kernel_item_registered(const char *symbolName);

/* Fill `out` with up to `capacity` entries; returns entries written. */
uint32_t ax_kernel_resolve_all(ax_symbol_value_t *out, uint32_t capacity);

/* Fill `out` with up to `capacity` set statuses; returns entries written. */
uint32_t ax_kernel_set_status(ax_set_status_t *out, uint32_t capacity);

/* JSON snapshot of every resolved symbol (caller frees). */
char *ax_kernel_offsets_json(void);

const char *ax_kernel_last_error(void);

#ifdef __cplusplus
}
#endif

#endif /* AX_KERNEL_H */
