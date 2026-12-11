#!/usr/bin/env python3
"""offsets_from_dump.py — turn an ax_kernel_dump output into kernel offsets.

Input : the `xpf_out.txt` produced by reimpl/kernel/tools/ax_kernel_dump.c
Output: `name 0x<offset>` lines, offset = value - kernel base

The kernel base comes from the Mach-O `__TEXT` vmaddr of the kernelcache
(0xFFFFFFF007004000 for iPhone16,1 / 22B83). Value 1 (kernel_el) and the
constants are printed as-is because they are not addresses.

With --prefs, the script also compares against the `darksword.*` keys the
original app cached in its own preferences on the device.

Usage:
  python analysis/tools/offsets_from_dump.py dist/ev_r11/kernel-resolve-evidence/xpf_out.txt
  python analysis/tools/offsets_from_dump.py <dump> --prefs dist/capture/20261211-134622/prefs/prefs-001.plist
"""

from __future__ import annotations

import argparse
import plistlib
import re
import sys

DEFAULT_BASE = 0xFFFFFFF007004000

# Values that are constants, not addresses.
CONSTANT_PREFIXES = (
    "kernelConstant.",
    "kernelStruct.",
    "kernelGadget.",
)


def parse_dump(path: str):
    rows = []
    for line in open(path, encoding="utf-8"):
        m = re.match(r"^(OK|MISS|NOREG|AXONLY)\s+0x([0-9a-fA-F]+)\s+(\S+)$", line.strip())
        if not m:
            continue
        rows.append((m.group(1), int(m.group(2), 16), m.group(3)))
    return rows


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("dump")
    ap.add_argument("--base", default=hex(DEFAULT_BASE))
    ap.add_argument("--prefs", default=None)
    args = ap.parse_args(argv[1:])

    base = int(args.base, 16)
    rows = parse_dump(args.dump)
    if not rows:
        print("no OK/MISS/NOREG lines found", file=sys.stderr)
        return 2

    print(f"# kernel base {base:#x}")
    print(f"{'status':6} {'offset':>12}  name")
    offsets = {}
    for status, value, name in rows:
        if status not in ("OK", "AXONLY") or value == 0:
            print(f"{status:6} {'-':>12}  {name}")
            continue
        if name.startswith(CONSTANT_PREFIXES):
            print(f"{status:6} {'0x%x' % value:>12}  {name}")
            continue
        off = value - base
        offsets[name] = off
        print(f"{status:6} {'0x%x' % off:>12}  {name}")

    if args.prefs:
        with open(args.prefs, "rb") as f:
            prefs = plistlib.load(f)
        print("\n# compare with the original's cached darksword.* offsets")
        pairs = [
            ("darksword.allprocoff", "kernelSymbol.allproc"),
            ("darksword.kernprocoff", "kernelSymbol.kernproc"),
            ("darksword.rootvnodeoff", "kernelSymbol.rootvnode"),
        ]
        for key, symbol in pairs:
            if key not in prefs:
                continue
            want = prefs[key]
            if symbol and symbol in offsets:
                got = offsets[symbol]
                print(f"{key:26} prefs={want:>12}  {symbol}={got:>12}  "
                      f"{'MATCH' if got == want else 'DIFF %+d' % (got - want)}")
            else:
                print(f"{key:26} prefs={want:>12}  (no matching symbol in dump)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
