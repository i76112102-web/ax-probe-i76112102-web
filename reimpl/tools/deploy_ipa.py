#!/usr/bin/env python3
"""Sign an unsigned IPA with the on-device AllInSign certificate and install it.

Pipeline (no macOS, no UI automation):
  1. normalise the IPA so it always contains ``Payload/<App>.app``
  2. sign with zsign + the p12/mobileprovision pulled out of AllInSign
  3. install through installation_proxy
  4. optionally launch the app and dump its Documents/*.log

The certificate material lives in ``dist/signer_cert`` (pulled from the
AllInSign container, password ``1``); zsign.exe lives in ``dist/zsign``.

Usage:
  python reimpl/tools/deploy_ipa.py dist/ev_x/DSTest-ipa/DSTest.ipa \
      --bundle com.axpro.reimpl.dstest --launch --log dstest.log
"""

from __future__ import annotations

import argparse
import asyncio
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[2]
ZSIGN = ROOT / "dist" / "zsign" / "zsign.exe"
CERT_DIR = ROOT / "dist" / "signer_cert"
P12 = CERT_DIR / "BN9FBSM8L6_14E015E7248BB4FA210DE72BF6DD2AE4.p12"
PROV = CERT_DIR / "BN9FBSM8L6_14E015E7248BB4FA210DE72BF6DD2AE4.mobileprovision"
P12_PASSWORD = "1"


def normalise_ipa(src: Path, work: Path) -> Path:
    """Return an IPA whose entries are rooted at ``Payload/``."""
    with zipfile.ZipFile(src) as zf:
        names = zf.namelist()
        if any(n.startswith("Payload/") for n in names):
            return src
        print(f"[i] {src.name} has no Payload/ prefix, repacking")
        zf.extractall(work / "raw")

    apps = [p for p in (work / "raw").iterdir() if p.suffix == ".app"]
    if len(apps) != 1:
        raise SystemExit(f"expected exactly one .app in {src}, found {[a.name for a in apps]}")

    payload = work / "repack" / "Payload"
    payload.mkdir(parents=True)
    shutil.copytree(apps[0], payload / apps[0].name)

    out = work / "normalised.ipa"
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(payload.rglob("*")):
            zf.write(path, path.relative_to(work / "repack").as_posix())
    print(f"[+] repacked -> {out} ({out.stat().st_size} B)")
    return out


def sign_ipa(src: Path, work: Path) -> Path:
    out = work / "signed.ipa"
    cmd = [
        str(ZSIGN),
        "-k", str(P12),
        "-p", P12_PASSWORD,
        "-m", str(PROV),
        "-o", str(out),
        str(src),
    ]
    print("[i] " + " ".join(cmd))
    proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
    tail = "\n".join((proc.stdout or "").splitlines()[-8:])
    print(tail)
    if proc.returncode != 0 or not out.exists():
        print(proc.stderr, file=sys.stderr)
        raise SystemExit("zsign failed")
    print(f"[+] signed -> {out} ({out.stat().st_size} B)")
    return out


def install(ipa: Path) -> None:
    cmd = [sys.executable, "-m", "pymobiledevice3", "apps", "install", str(ipa)]
    proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
    print("\n".join((proc.stdout or "").splitlines()[-6:]))
    if proc.returncode != 0:
        print(proc.stderr, file=sys.stderr)
        raise SystemExit("install failed")


async def _launch_and_log(bundle: str, log_name: str, wait: int, serial: str) -> None:
    from pymobiledevice3.lockdown import create_using_usbmux
    from pymobiledevice3.services.house_arrest import HouseArrestService

    cmd = [
        sys.executable, "-m", "pymobiledevice3", "developer", "core-device",
        "launch-application", "--kill-existing", bundle,
    ]
    subprocess.run(cmd, capture_output=True, text=True, errors="replace")
    print(f"[+] launched {bundle}, waiting {wait}s")
    await asyncio.sleep(wait)

    ld = await create_using_usbmux(serial=serial, connection_type="Network")
    svc = await HouseArrestService.create(lockdown=ld, bundle_id=bundle, documents_only=True)
    try:
        data = await svc.get_file_contents(f"Documents/{log_name}")
        text = data.decode("utf-8", "replace")
        out = ROOT / "dist" / log_name
        out.write_text(text, encoding="utf-8")
        print(f"[+] {log_name}: {len(data)} B -> {out}")
        print(text)
    finally:
        await svc.close()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("ipa", type=Path)
    ap.add_argument("--bundle", default="com.axpro.reimpl.dstest")
    ap.add_argument("--launch", action="store_true")
    ap.add_argument("--log", default="dstest.log")
    ap.add_argument("--wait", type=int, default=30)
    ap.add_argument("--serial", default="00008130-0014356C228A001C")
    args = ap.parse_args()

    for need in (ZSIGN, P12, PROV):
        if not need.exists():
            raise SystemExit(f"missing {need}")

    work = Path(tempfile.mkdtemp(prefix="deploy_ipa_"))
    try:
        normalised = normalise_ipa(args.ipa.resolve(), work)
        signed = sign_ipa(normalised, work)
        install(signed)
        if args.launch:
            asyncio.run(_launch_and_log(args.bundle, args.log, args.wait, args.serial))
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
