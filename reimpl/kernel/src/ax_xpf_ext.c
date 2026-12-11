//
//  ax_xpf_ext.c
//  The two symbols AX Pro Max registers on top of upstream XPF.
//
//  Evidence (analysis/out/symbol_registry.json + KERNEL.md §4.1):
//    kernelSymbol.kernproc  resolver 0x100b05350  register 0x100b0074c
//    kernelSymbol.pe_state  resolver 0x100b05504  register 0x100b0076c
//
//  Upstream opa334/XPF registers 100 items but neither of these two
//  (reimpl/kernel/coverage.json: covered 73/75).
//
//  Both finders were re-derived on 2026-12-11 from the AX disassembly and
//  validated offline against the kernelcache the original app itself cached
//  in its container (Documents/kernelcache -> IMG4/LZFSE -> 62,062,592 byte
//  Mach-O, SHA-256 0CCE55C3...349D, byte-identical to the 22B83 IPSW copy in
//  dist/kc).  analysis/tools/finder_proto.py is the executable version of the
//  same two algorithms.
//
//  kernproc (0x100b05350):
//      "p != kernproc" -> xref(REFERENCE) yields the ADD of the panic string,
//      then xref(JUMP) to (ADD-4) yields the conditional branch that enters the
//      panic block, and the two instructions right before that branch are the
//      ADRP+LDR pair that loads the symbol:
//
//          84c0a18  adrp x8, 0xfffffff007ab6000
//          84c0a1c  ldr  x8, [x8, #8]        ; kernproc
//          84c0a20  cmp  x8, x0
//          84c0a24  b.eq 84c0a74             ; panic("p != kernproc")
//
//      -> 0xFFFFFFF007AB6008, offset 0xAB2008 = 11214856, which is exactly
//      darksword.kernprocoff in the device prefs.
//
//  pe_state (0x100b05504):
//      "BBBBBBBBGGGGGGGGRRRRRRRR" -> xref(REFERENCE) yields the ADD, then the
//      code walks backwards up to 0x1FD bytes looking for an ADRP whose Rd
//      feeds the Rn of the following ADD, skipping the anchor's own pair:
//
//          86bdac4  adrp x8, 0xfffffff007ab5000
//          86bdac8  add  x8, x8, #0x3d0
//          86bdad0  str  w9, [x8]            ; PE_state.initialized = 1
//          86bdad4  str  x19, [x8, #0xa0]    ; PE_state.bootArgs = boot_args
//
//      -> 0xFFFFFFF007AB53D0, offset 0xAB13D0.  Cross-check: the kernel reads
//      [0xFFFFFFF007AB5470] (PE_state+0xA0, bootArgs) at 100 call sites.
//
#include "ax_xpf_ext.h"

#include <stdint.h>

#include <xpf.h>
#include <choma/PatchFinder_arm64.h>

static uint64_t ax_string_address(const char *anchor)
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
    return strAddr;
}

static uint64_t ax_first_xref(uint64_t target, PFXrefTypeMask mask)
{
    PFXrefMetric *metric = pfmetric_xref_init(target, mask);
    if (!metric) {
        return 0;
    }
    __block uint64_t xrefAddr = 0;
    pfmetric_run(gXPF.kernelTextSection, metric, ^(uint64_t vmaddr, bool *stop) {
        xrefAddr = vmaddr;
        *stop = true;
    });
    pfmetric_free(metric);
    return xrefAddr;
}

/* 0x100b05350 */
static uint64_t ax_find_kernproc(void)
{
    uint64_t strAddr = ax_string_address("p != kernproc");
    if (!strAddr) {
        return 0;
    }

    /* ADD of the ADRP+ADD pair that materialises the panic string. */
    uint64_t addAddr = ax_first_xref(strAddr, XREF_TYPE_MASK_REFERENCE);
    if (!addAddr) {
        return 0;
    }

    /* The conditional branch that enters the panic block targets the ADRP. */
    uint64_t branchAddr = ax_first_xref(addAddr - 4, XREF_TYPE_MASK_JUMP);
    if (!branchAddr) {
        return 0;
    }

    return pfsec_arm64_resolve_adrp_ldr_str_add_reference(gXPF.kernelTextSection,
                                                          branchAddr - 0xC,
                                                          branchAddr - 0x8);
}

/* 0x100b05504 */
static uint64_t ax_find_pe_state(void)
{
    uint64_t strAddr = ax_string_address("BBBBBBBBGGGGGGGGRRRRRRRR");
    if (!strAddr) {
        return 0;
    }

    uint64_t addAddr = ax_first_xref(strAddr, XREF_TYPE_MASK_REFERENCE);
    if (!addAddr) {
        return 0;
    }

    /* The original walks backwards at most 0x1FD bytes from the ADD. */
    for (uint32_t i = 0; i < 0x1FD / 4; i++) {
        uint64_t pc = addAddr - (uint64_t)i * 4;

        uint32_t adrpInst = pfsec_read32(gXPF.kernelTextSection, pc);
        uint64_t page = 0;
        arm64_register rd = ARM64_REG_ANY;
        bool isAdrp = false;
        if (arm64_dec_adr_p(adrpInst, pc, &page, &rd, &isAdrp) != 0 || !isAdrp) {
            continue;
        }

        uint32_t addInst = pfsec_read32(gXPF.kernelTextSection, pc + 4);
        arm64_register dst = ARM64_REG_ANY;
        arm64_register src = ARM64_REG_ANY;
        uint16_t imm = 0;
        if (arm64_dec_add_imm(addInst, &dst, &src, &imm) != 0) {
            continue;
        }
        if (ARM64_REG_GET_NUM(src) != ARM64_REG_GET_NUM(rd)) {
            continue;
        }

        uint64_t value = page + imm;
        if (value == strAddr) {
            /* The anchor's own ADRP+ADD, not the PE_state pair. */
            continue;
        }
        return value;
    }

    return 0;
}

void ax_xpf_ext_register(void)
{
    xpf_item_register("kernelSymbol.kernproc", (void *)ax_find_kernproc, NULL);
    xpf_item_register("kernelSymbol.pe_state", (void *)ax_find_pe_state, NULL);
}
