#!/usr/bin/env python3
"""Offline prototype of the two AX-only XPF finders (kernproc / pe_state).

Ground truth comes from the device itself:
  * the kernelcache the original app cached in its container
    (Documents/kernelcache, IMG4+LZFSE, decompresses to the same SHA-256 as
    dist/kc/iPhone16,1_22B83_kernelcache.release.iphone16.dec)
  * darksword.kernprocoff / allprocoff / rootvnodeoff in its prefs plist.

The finders are reverse-engineered from the AX binary:
  kernproc  0x100b05350 : string -> xref(ADD) -> branch to ADD-4
                          -> ADRP at branch-0xC + LDR at branch-0x8
  pe_state  0x100b05504 : string -> xref(ADD) -> scan backwards for the
                          next ADRP+ADD pair (skip the anchor's own pair)

Run:
  python analysis/tools/finder_proto.py [kernelcache.raw]
"""

import os
import struct
import sys

KERNEL_BASE = 0xFFFFFFF007004000

# file offset -> size, all segments are mapped 1:1 (file offset == vm - base)
SEGMENTS = [
    (0x0, 0x8000),
    (0x8000, 10502144),
    (0xF48000, 40583168),
    (0x35FC000, 32768),
]


def load(path):
    with open(path, "rb") as f:
        return f.read()


def words_of(data, off, size):
    return struct.unpack_from("<%dI" % (size // 4), data, off)


def find_cstring(data, needle):
    """Search the three executable/const segments for a NUL-terminated string."""
    pat = needle.encode() + b"\0"
    hits = []
    for off, size in SEGMENTS:
        start = 0
        while True:
            i = data.find(pat, off + start, off + size)
            if i < 0:
                break
            hits.append(i)
            start = i - off + 1
    return hits


def adrp_target(word, pc):
    if (word & 0x9F000000) != 0x90000000:
        return None
    immlo = (word >> 29) & 3
    immhi = (word >> 5) & 0x7FFFF
    imm = (immhi << 2) | immlo
    if imm & (1 << 20):
        imm -= 1 << 21
    return (pc & ~0xFFF) + (imm << 12)


def add_imm(word):
    if (word & 0xFFC00000) != 0x91000000:
        return None
    return (word >> 10) & 0xFFF, (word >> 5) & 0x1F, word & 0x1F


def ldr_imm(word):
    if (word & 0xFFC00000) != 0xF9400000:
        return None
    return ((word >> 10) & 0xFFF) * 8, (word >> 5) & 0x1F, word & 0x1F


def find_adrp_add_xrefs(data, target):
    """All ADRP+ADD pairs that materialise `target` (returns ADD addresses)."""
    out = []
    for off, size in SEGMENTS:
        ws = words_of(data, off, size)
        va = KERNEL_BASE + off
        for i, w in enumerate(ws):
            pc = va + i * 4
            page = adrp_target(w, pc)
            if page is None:
                continue
            rd = w & 0x1F
            for k in range(1, 12):
                if i + k >= len(ws):
                    break
                dec = add_imm(ws[i + k])
                if not dec:
                    continue
                imm, rn, _ = dec
                if rn == rd and page + imm == target:
                    out.append(va + (i + k) * 4)
    return out


def find_branches_to(data, target):
    """B / B.cond / CBZ / CBNZ / TBZ / TBNZ whose target is `target`."""
    out = []
    for off, size in SEGMENTS:
        ws = words_of(data, off, size)
        va = KERNEL_BASE + off
        for i, w in enumerate(ws):
            pc = va + i * 4
            # B / BL: 000101xx
            if (w & 0x7C000000) == 0x14000000:
                imm = w & 0x3FFFFFF
                if imm & (1 << 25):
                    imm -= 1 << 26
                if pc + imm * 4 == target:
                    out.append(pc)
                continue
            # B.cond: 01010100
            if (w & 0xFF000010) == 0x54000000:
                imm = (w >> 5) & 0x7FFFF
                if imm & (1 << 18):
                    imm -= 1 << 19
                if pc + imm * 4 == target:
                    out.append(pc)
                continue
            # CBZ / CBNZ: x0110100
            if (w & 0x7E000000) == 0x34000000:
                imm = (w >> 5) & 0x7FFFF
                if imm & (1 << 18):
                    imm -= 1 << 19
                if pc + imm * 4 == target:
                    out.append(pc)
                continue
            # TBZ / TBNZ: x0110110
            if (w & 0x7E000000) == 0x36000000:
                imm = (w >> 5) & 0x3FFF
                if imm & (1 << 13):
                    imm -= 1 << 14
                if pc + imm * 4 == target:
                    out.append(pc)
    return out


def resolve_adrp_ldr(data, adrp_pc, ldr_pc):
    w1 = struct.unpack_from("<I", data, adrp_pc - KERNEL_BASE)[0]
    w2 = struct.unpack_from("<I", data, ldr_pc - KERNEL_BASE)[0]
    page = adrp_target(w1, adrp_pc)
    dec = ldr_imm(w2)
    if page is None or dec is None:
        return None
    imm, rn, _rt = dec
    if rn != (w1 & 0x1F):
        return None
    return page + imm


def find_kernproc(data):
    strs = find_cstring(data, "p != kernproc")
    if len(strs) != 1:
        return None, "anchor count=%d" % len(strs)
    str_va = KERNEL_BASE + strs[0]
    xrefs = find_adrp_add_xrefs(data, str_va)
    if len(xrefs) != 1:
        return None, "xref count=%d" % len(xrefs)
    add_va = xrefs[0]
    branches = find_branches_to(data, add_va - 4)
    if len(branches) != 1:
        return None, "branch count=%d" % len(branches)
    br = branches[0]
    return resolve_adrp_ldr(data, br - 0xC, br - 0x8), "add=%#x br=%#x" % (add_va, br)


def find_pe_state(data):
    strs = find_cstring(data, "BBBBBBBBGGGGGGGGRRRRRRRR")
    if len(strs) != 1:
        return None, "anchor count=%d" % len(strs)
    str_va = KERNEL_BASE + strs[0]
    xrefs = find_adrp_add_xrefs(data, str_va)
    if len(xrefs) != 1:
        return None, "xref count=%d" % len(xrefs)
    addr = xrefs[0]
    for step in range(0, 0x1FD // 4):
        pc = addr - step * 4
        w1 = struct.unpack_from("<I", data, pc - KERNEL_BASE)[0]
        page = adrp_target(w1, pc)
        if page is None:
            continue
        w2 = struct.unpack_from("<I", data, pc + 4 - KERNEL_BASE)[0]
        dec = add_imm(w2)
        if not dec:
            continue
        imm, rn, _rd = dec
        if rn != (w1 & 0x1F):
            continue
        value = page + imm
        if value == str_va:
            continue  # the anchor's own ADRP+ADD
        return value, "pair=%#x/%#x" % (pc, pc + 4)
    return None, "no pair"


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else (
        "dist/capture/20261211-173839/appdata/kernelcache.raw"
    )
    if not os.path.exists(path):
        sys.exit("kernelcache not found: %s" % path)
    data = load(path)
    print("kernelcache  %s  %d bytes" % (path, len(data)))

    kernproc, note = find_kernproc(data)
    print("kernproc     %s  (offset %s)  [%s]" % (
        hex(kernproc) if kernproc else None,
        hex(kernproc - KERNEL_BASE) if kernproc else None,
        note,
    ))
    print("  prefs      darksword.kernprocoff = 11214856 (0xAB2008)")

    pe_state, note = find_pe_state(data)
    print("pe_state     %s  (offset %s)  [%s]" % (
        hex(pe_state) if pe_state else None,
        hex(pe_state - KERNEL_BASE) if pe_state else None,
        note,
    ))

    # fixed reference points from the same kernelcache, for sanity
    for name, off in (("allproc", 0x38DB078), ("rootvnode", 0x38DB690)):
        print("%-12s %#x  (prefs offset %d)" % (
            name, KERNEL_BASE + off, off,
        ))


if __name__ == "__main__":
    main()
