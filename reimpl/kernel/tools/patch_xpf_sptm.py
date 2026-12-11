#!/usr/bin/env python3
"""Apply the SPTM section-fallback patch to a fresh XPF checkout.

Why this exists
---------------
Upstream XPF (pinned 9e12b8fa) picks the section used by
`xpf_find_PT_INDEX_MAX` like this:

    PFSection *textSection = gXPF.kernelIsArm64e ? gXPF.kernelPPLTextSection
                                                  : gXPF.kernelTextSection;

On an SPTM kernelcache there is no `__PPLTEXT` segment at all. Measured on
iPhone16,1 / 22B83 (dist/kc/...dec, 62,062,592 B) the segments are:

    __TEXT __PRELINK_TEXT __DATA_CONST __DATA_SPTM __TEXT_EXEC
    __TEXT_BOOT_EXEC __PRELINK_INFO __DATA __LINKEDIT

so `gXPF.kernelPPLTextSection` is NULL and `pfsec_read32(NULL, ...)` segfaults.
The original AX Pro Max resolves this symbol on the same device (its `physmap`
descriptor at 0x10105b620 lists `kernelConstant.PT_INDEX_MAX` as metric [8]),
which is direct evidence that AX ships a modified XPF rather than upstream
verbatim. This patch reproduces that behaviour: when the PPL section is
missing, fall back to `__TEXT_EXEC`.

The patch is textual and verified: if the anchor is not found exactly once the
script exits non-zero instead of silently producing a different binary.
"""

import argparse
import sys

ORIGINAL = (
    "\tPFSection *textSection = gXPF.kernelIsArm64e ? gXPF.kernelPPLTextSection "
    ": gXPF.kernelTextSection;"
)
PATCHED = (
    "\t/* AX reimpl: SPTM kernels have no __PPLTEXT; fall back to __TEXT_EXEC. */\n"
    "\tPFSection *textSection = (gXPF.kernelIsArm64e && gXPF.kernelPPLTextSection) "
    "? gXPF.kernelPPLTextSection : gXPF.kernelTextSection;"
)


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--xpf", required=True, help="path to the XPF checkout")
    ap.add_argument("--check", action="store_true", help="only verify, do not write")
    args = ap.parse_args(argv[1:])

    path = args.xpf.rstrip("/\\") + "/src/common.c"
    try:
        src = open(path, encoding="utf-8").read()
    except OSError as exc:
        print(f"cannot read {path}: {exc}", file=sys.stderr)
        return 2

    if PATCHED in src:
        print(f"already patched: {path}")
        return 0

    n = src.count(ORIGINAL)
    if n != 1:
        print(
            f"anchor count = {n} (expected 1) in {path}; upstream changed, "
            f"re-derive the patch",
            file=sys.stderr,
        )
        return 3

    if args.check:
        print(f"anchor found once in {path}, patch not applied (--check)")
        return 0

    open(path, "w", encoding="utf-8", newline="").write(src.replace(ORIGINAL, PATCHED))
    print(f"patched: {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
