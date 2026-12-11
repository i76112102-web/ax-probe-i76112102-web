//
//  ax_xpf_ext.c
//  The two symbols AX Pro Max registers on top of upstream XPF.
//
//  Evidence (analysis/out/symbol_registry.json + KERNEL.md §4.1):
//    kernelSymbol.kernproc  resolver 0x100b05350  register 0x100b0074c
//    kernelSymbol.pe_state  resolver 0x100b05504  register 0x100b0076c
//
//  Upstream opa334/XPF registers 100 items but neither of these two
//  (reimpl/kernel/coverage.json: covered 73/75).  Both AX finders use the
//  same idiom as upstream xpf_find_allproc:
//
//      string anchor -> xref -> next LDR -> resolve ADRP+LDR pair
//
//  Anchors taken from the resolver bodies:
//    kernproc: "p != kernproc"                     (0x100cf6d84)
//    pe_state: "BBBBBBBBGGGGGGGGRRRRRRRR"          (0x100cf6dd2, PE video colours)
//
//  Status: reconstructed from disassembly; not yet validated against a real
//  kernelcache (see reimpl/kernel/README.md §5).
//
#include "ax_xpf_ext.h"

#include <stdint.h>

#include <xpf.h>

static uint64_t ax_string_xref(const char *anchor)
{
    PFStringMetric *metric = pfmetric_string_init(anchor);
    if (!metric) {
        return 0;
    }
    __block uint64_t strAddr = 0;
    pfmetric_run(gXPF.kernelStringSection, metric, ^(uint64_t vmaddr, bool *stop) {
        strAddr = vmaddr;
        *stop = true;
    });
    pfmetric_free(metric);
    if (!strAddr) {
        return 0;
    }

    PFXrefMetric *xrefMetric = pfmetric_xref_init(strAddr, XREF_TYPE_MASK_REFERENCE);
    if (!xrefMetric) {
        return 0;
    }
    __block uint64_t xrefAddr = 0;
    pfmetric_run(gXPF.kernelTextSection, xrefMetric, ^(uint64_t vmaddr, bool *stop) {
        xrefAddr = vmaddr;
        *stop = true;
    });
    pfmetric_free(xrefMetric);
    return xrefAddr;
}

/* Resolve the first ADRP+LDR pair at or after `addr`, with a small fallback
 * window because the pair may start one or two instructions earlier. */
static uint64_t ax_resolve_pair_near(uint64_t addr)
{
    if (!addr) {
        return 0;
    }
    uint64_t v = pfsec_arm64_resolve_adrp_ldr_str_add_reference_auto(gXPF.kernelTextSection, addr);
    if (!v) {
        v = pfsec_arm64_resolve_adrp_ldr_str_add_reference_auto(gXPF.kernelTextSection, addr - 4);
    }
    if (!v) {
        v = pfsec_arm64_resolve_adrp_ldr_str_add_reference_auto(gXPF.kernelTextSection, addr - 8);
    }
    return v;
}

/* 0x100b05350 */
static uint64_t ax_find_kernproc(void)
{
    uint64_t xref = ax_string_xref("p != kernproc");
    if (!xref) {
        return 0;
    }

    uint32_t ldrAny = 0, ldrAnyMask = 0;
    arm64_gen_ldr_imm(0, LDR_STR_TYPE_UNSIGNED, ARM64_REG_ANY, ARM64_REG_ANY,
                      OPT_UINT64_NONE, &ldrAny, &ldrAnyMask);

    /* The assert path loads kernproc twice within the next few instructions. */
    uint64_t firstLdr = pfsec_find_next_inst(gXPF.kernelTextSection, xref, 4, ldrAny, ldrAnyMask);
    if (!firstLdr) {
        return 0;
    }
    uint64_t secondLdr = pfsec_find_next_inst(gXPF.kernelTextSection, firstLdr - 4, 2,
                                              ldrAny, ldrAnyMask);
    if (!secondLdr) {
        return 0;
    }
    return ax_resolve_pair_near(secondLdr - 8);
}

/* 0x100b05504 */
static uint64_t ax_find_pe_state(void)
{
    uint64_t xref = ax_string_xref("BBBBBBBBGGGGGGGGRRRRRRRR");
    if (!xref) {
        return 0;
    }

    uint32_t ldrAny = 0, ldrAnyMask = 0;
    arm64_gen_ldr_imm(0, LDR_STR_TYPE_UNSIGNED, ARM64_REG_ANY, ARM64_REG_ANY,
                      OPT_UINT64_NONE, &ldrAny, &ldrAnyMask);

    uint64_t ldrAddr = pfsec_find_next_inst(gXPF.kernelTextSection, xref, 4, ldrAny, ldrAnyMask);
    if (!ldrAddr) {
        return 0;
    }
    return ax_resolve_pair_near(ldrAddr - 8);
}

void ax_xpf_ext_register(void)
{
    xpf_item_register("kernelSymbol.kernproc", (void *)ax_find_kernproc, NULL);
    xpf_item_register("kernelSymbol.pe_state", (void *)ax_find_pe_state, NULL);
}
