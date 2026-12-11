#ifndef AX_XPF_EXT_H
#define AX_XPF_EXT_H

#ifdef __cplusplus
extern "C" {
#endif

/* Registers kernelSymbol.kernproc and kernelSymbol.pe_state.
 * Must be called after xpf_start_with_kernel_path(). */
void ax_xpf_ext_register(void);

#ifdef __cplusplus
}
#endif

#endif /* AX_XPF_EXT_H */
