#!/usr/bin/env python3
"""Compare the symbol names hard-coded in AX Pro Max with the vendored XPF source.

Inputs
  analysis/out/symbol_registry.json   -- 81 registration sites extracted from Tips
  <xpf-src>/*.c                       -- xpf_item_register("...") + XPFSet.metrics

Exit code 0 only when every name AX Pro Max registers is provided by XPF.
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))))
DEFAULT_REG = os.path.join(ROOT, "analysis", "out", "symbol_registry.json")
DEFAULT_SRC = os.path.join(ROOT, "dist", "vendor", "XPF-main", "src")

REG_RE = re.compile(r'xpf_item_register\(\s*"([^"]+)"')
METRIC_RE = re.compile(r'^\s*"((?:kernelSymbol|kernelGadget|kernelStruct|kernelConstant)\.[^"]+)"')


def load_ax_names(path: str) -> tuple[list[str], list[str]]:
    data = json.load(open(path, encoding="utf-8"))
    ordered = [e["name"] for e in data]
    return ordered, sorted(set(ordered))


def load_xpf_names(src_dir: str) -> tuple[set[str], set[str]]:
    registered: set[str] = set()
    metrics: set[str] = set()
    for path in glob.glob(os.path.join(src_dir, "*.c")):
        for line in open(path, encoding="utf-8", errors="replace"):
            m = REG_RE.search(line)
            if m:
                registered.add(m.group(1))
            m = METRIC_RE.match(line)
            if m:
                metrics.add(m.group(1))
    return registered, metrics


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--registry", default=DEFAULT_REG)
    ap.add_argument("--xpf-src", default=DEFAULT_SRC)
    ap.add_argument("--json-out", default=os.path.join(ROOT, "reimpl", "kernel", "coverage.json"))
    args = ap.parse_args()

    ordered, ax_unique = load_ax_names(args.registry)
    registered, metrics = load_xpf_names(args.xpf_src)
    provided = registered | metrics

    missing = [n for n in ax_unique if n not in provided]
    extra = sorted(n for n in provided if n not in set(ax_unique))

    report = {
        "ax_entries": len(ordered),
        "ax_unique": len(ax_unique),
        "xpf_registered": len(registered),
        "xpf_metrics": len(metrics),
        "xpf_provided": len(provided),
        "covered": len(ax_unique) - len(missing),
        "missing": missing,
        "xpf_only": extra,
    }
    os.makedirs(os.path.dirname(args.json_out), exist_ok=True)
    with open(args.json_out, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    print(f"AX entries           : {report['ax_entries']} ({report['ax_unique']} unique)")
    print(f"XPF provided         : {report['xpf_provided']} "
          f"(register={report['xpf_registered']}, metrics={report['xpf_metrics']})")
    print(f"covered              : {report['covered']}/{report['ax_unique']}")
    if missing:
        print("MISSING (AX uses, XPF lacks):")
        for n in missing:
            print(f"  - {n}")
    if extra:
        print(f"XPF-only ({len(extra)}), first 20:")
        for n in extra[:20]:
            print(f"  + {n}")
    print(f"wrote {args.json_out}")
    return 0 if not missing else 1


if __name__ == "__main__":
    sys.exit(main())
