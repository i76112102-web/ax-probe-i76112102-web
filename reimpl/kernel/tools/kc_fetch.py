#!/usr/bin/env python3
"""kc_fetch.py — libgrabkernel2 获取链路的独立复刻实现（不依赖 iOS 设备）。

链路依据 Tips 二进制内 libgrabkernel2 的反汇编结论（见 analysis/out/KC_FETCH_STRINGS.md）：

  1) GET https://api.appledb.dev/ios/{osStr};{build}.json
     失败时回退 GET https://api.appledb.dev/ios/main.json.xz（LZMA 解压后按 osStr+build 过滤）
  2) 在 sources[] 中挑选：deviceMap 命中 model、type ∈ {ipsw, ota}、无 prerequisiteBuild、
     links[] 中 active == true 且 host 不在拒绝名单（adcdownload.apple.com /
     download.developer.apple.com / developer.apple.com —— 这三个都需要 Apple 开发者鉴权）
  3) 用 PartialZip（HTTP Range 只读远程 zip 的中央目录）取 BuildManifest.plist
       IPSW: "BuildManifest.plist"
       OTA : "AssetData/boot/BuildManifest.plist"
  4) BuildIdentities[] 跳过 Variant 以 "Research" 开头者，取
     Manifest.KernelCache.Info.Path / .Digest（同时打印 Ap,SecurePageTableMonitor /
     Ap,TrustedExecutionMonitor 的 Path）
  5) 同样用 PartialZip 取 kernelcache 条目 → 识别容器（IM4P / LZFSE bvx2 / LZSS complzss /
     裸 Mach-O）→ 能解就解 → 落盘 + sha256

用法：
  python reimpl/kernel/tools/kc_fetch.py --model iPhone16,1 --build 22B83 --out dist/kc/
  python reimpl/kernel/tools/kc_fetch.py --model iPhone16,1 --build 22B83 --out dist/kc/ \
      --with-sptm-txm --timeout 180

依赖：仅标准库；LZFSE 若装了 `lzfse` 模块（Anaconda 环境已装）则自动使用。
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import json
import lzma
import os
import plistlib
import socket
import ssl
import struct
import sys
import time
import zlib
from urllib.parse import urljoin, urlsplit

UA = "kc_fetch/1.0 (libgrabkernel2 reimpl)"
HOST_DENYLIST = {
    "adcdownload.apple.com",
    "download.developer.apple.com",
    "developer.apple.com",
}
MACHO_MAGICS = {
    b"\xcf\xfa\xed\xfe": "macho64-le",
    b"\xfe\xed\xfa\xcf": "macho64-be",
    b"\xce\xfa\xed\xfe": "macho32-le",
    b"\xfe\xed\xfa\xce": "macho32-be",
    b"\xca\xfe\xba\xbe": "fat-be",
    b"\xbe\xba\xfe\xca": "fat-le",
}


# --------------------------------------------------------------------------- logging

class Log:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def __call__(self, msg: str = "") -> None:
        print(msg, flush=True)
        self.lines.append(msg)


LOG = Log()


def human(n: int | None) -> str:
    if n is None:
        return "?"
    units = ["B", "KiB", "MiB", "GiB"]
    f = float(n)
    for u in units:
        if f < 1024 or u == units[-1]:
            return f"{f:.1f}{u}" if u != "B" else f"{int(f)}B"
        f /= 1024
    return f"{n}B"


# --------------------------------------------------------------------------- HTTP

class HTTP:
    """极简 HTTP 客户端：显式 Range、手动重定向、逐请求日志。"""

    def __init__(self, timeout: float = 90.0) -> None:
        self.timeout = timeout
        self.requests: list[dict] = []

    def _connect(self, scheme: str, host: str):
        if scheme == "https":
            ctx = ssl.create_default_context()
            return http.client.HTTPSConnection(host, timeout=self.timeout, context=ctx)
        return http.client.HTTPConnection(host, timeout=self.timeout)

    def _log(self, method: str, url: str, rng: str | None, status: int, nbytes: int | None) -> None:
        tag = f"Range {rng}" if rng else "no-range"
        LOG(f"[http] {method} {url} ({tag}) -> {status}, {human(nbytes)}")
        self.requests.append({"method": method, "url": url, "range": rng,
                              "status": status, "bytes": nbytes})

    def _open(self, method: str, url: str, headers: dict[str, str], max_redirects: int = 8):
        headers = dict(headers)
        headers.setdefault("User-Agent", UA)
        headers.setdefault("Accept", "*/*")
        for _ in range(max_redirects):
            parts = urlsplit(url)
            conn = self._connect(parts.scheme, parts.netloc)
            path = parts.path or "/"
            if parts.query:
                path += "?" + parts.query
            conn.request(method, path, headers=headers)
            resp = conn.getresponse()
            if resp.status in (301, 302, 303, 307, 308):
                loc = resp.getheader("Location")
                resp.read()
                conn.close()
                if not loc:
                    raise RuntimeError(f"redirect without Location: {url}")
                url = urljoin(url, loc)
                continue
            return conn, resp, url
        raise RuntimeError(f"too many redirects: {url}")

    def head(self, url: str) -> tuple[int, dict[str, str]]:
        conn, resp, final = self._open("HEAD", url, {})
        status = resp.status
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        resp.read()
        conn.close()
        self._log("HEAD", final, None, status, int(hdrs["content-length"]) if hdrs.get("content-length", "").isdigit() else None)
        return status, hdrs

    def get_bytes(self, url: str, rng: tuple[int, int] | None = None) -> tuple[int, bytes, dict[str, str]]:
        headers = {}
        rng_s = None
        if rng is not None:
            rng_s = f"bytes={rng[0]}-{rng[1]}"
            headers["Range"] = rng_s
        conn, resp, final = self._open("GET", url, headers)
        status = resp.status
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        data = resp.read()
        conn.close()
        if status == 200 and rng is not None and rng[0] > 0:
            # 服务器忽略了 Range：裁掉前缀
            data = data[rng[0]: rng[1] + 1]
        self._log("GET", final, rng_s, status, len(data))
        return status, data, hdrs

    def stream_range(self, url: str, start: int, end: int, sink, chunk: int = 4 << 20) -> int:
        """把 bytes=start-end 流式写入 sink(bytes)，返回写入字节数。"""
        rng_s = f"bytes={start}-{end}"
        conn, resp, final = self._open("GET", url, {"Range": rng_s})
        status = resp.status
        if status not in (200, 206):
            body = resp.read()
            conn.close()
            self._log("GET", final, rng_s, status, len(body))
            raise RuntimeError(f"HTTP {status} for range {rng_s}: {body[:200]!r}")
        skip = start if (status == 200 and start > 0) else 0
        total = 0
        remaining = end - start + 1
        while remaining > 0:
            block = resp.read(min(chunk, remaining))
            if not block:
                break
            if skip:
                if len(block) <= skip:
                    skip -= len(block)
                    continue
                block = block[skip:]
                skip = 0
            sink(block)
            total += len(block)
            remaining -= len(block)
        conn.close()
        self._log("GET", final, rng_s, status, total)
        return total


# --------------------------------------------------------------------------- PartialZip

class ZipEntry:
    __slots__ = ("name", "method", "csize", "usize", "local_off")

    def __init__(self, name: str, method: int, csize: int, usize: int, local_off: int) -> None:
        self.name = name
        self.method = method
        self.csize = csize
        self.usize = usize
        self.local_off = local_off


class PartialZip:
    """按 HTTP Range 读取远程 zip：只取 EOCD + 中央目录 + 目标条目的数据段。"""

    def __init__(self, url: str, http: HTTP) -> None:
        self.url = url
        self.http = http
        self.size = self._file_size()
        self.entries: dict[str, ZipEntry] = {}
        self._load_central_directory()

    # -- helpers ---------------------------------------------------------
    def _file_size(self) -> int:
        try:
            status, hdrs = self.http.head(self.url)
            if status == 200 and hdrs.get("content-length", "").isdigit():
                return int(hdrs["content-length"])
        except Exception as exc:  # noqa: BLE001
            LOG(f"[warn] HEAD failed ({exc}); falling back to Range probe")
        status, data, hdrs = self.http.get_bytes(self.url, (0, 0))
        cr = hdrs.get("content-range", "")
        if "/" in cr:
            tail = cr.rsplit("/", 1)[1].strip()
            if tail.isdigit():
                return int(tail)
        raise RuntimeError(f"cannot determine size of {self.url} (status={status})")

    def read(self, start: int, end: int) -> bytes:
        status, data, _ = self.http.get_bytes(self.url, (start, end))
        if status not in (200, 206):
            raise RuntimeError(f"range read failed: HTTP {status}")
        return data

    # -- central directory ----------------------------------------------
    def _load_central_directory(self) -> None:
        tail_len = min(self.size, 65557 + 4096)
        tail_start = self.size - tail_len
        tail = self.read(tail_start, self.size - 1)

        eocd_pos = tail.rfind(b"PK\x05\x06")
        if eocd_pos < 0:
            raise RuntimeError("EOCD not found (not a zip?)")
        eocd = tail[eocd_pos:eocd_pos + 22]
        (n_total, cd_size, cd_off) = struct.unpack_from("<HII", eocd, 10)
        zip64 = (n_total == 0xFFFF or cd_size == 0xFFFFFFFF or cd_off == 0xFFFFFFFF)

        if zip64:
            loc_abs = tail_start + eocd_pos - 20
            if loc_abs >= 0:
                loc = self.read(loc_abs, loc_abs + 19)
                if loc[:4] == b"PK\x06\x07":
                    z64_off = struct.unpack_from("<Q", loc, 8)[0]
                    z64 = self.read(z64_off, z64_off + 55)
                    if z64[:4] != b"PK\x06\x06":
                        raise RuntimeError("bad ZIP64 EOCD")
                    (n_total, cd_size, cd_off) = struct.unpack_from("<QQQ", z64, 32)
                else:
                    raise RuntimeError("ZIP64 locator missing")

        LOG(f"[zip] size={human(self.size)} entries={n_total} cd_off={cd_off} cd_size={human(cd_size)}"
            + (" (zip64)" if zip64 else ""))
        cd = self.read(cd_off, cd_off + cd_size - 1)

        pos = 0
        while pos + 46 <= len(cd) and cd[pos:pos + 4] == b"PK\x01\x02":
            method = struct.unpack_from("<H", cd, pos + 10)[0]
            csize = struct.unpack_from("<I", cd, pos + 20)[0]
            usize = struct.unpack_from("<I", cd, pos + 24)[0]
            nlen = struct.unpack_from("<H", cd, pos + 28)[0]
            elen = struct.unpack_from("<H", cd, pos + 30)[0]
            clen = struct.unpack_from("<H", cd, pos + 32)[0]
            local_off = struct.unpack_from("<I", cd, pos + 42)[0]
            name = cd[pos + 46:pos + 46 + nlen].decode("utf-8", "replace")
            extra = cd[pos + 46 + nlen:pos + 46 + nlen + elen]

            # ZIP64 扩展字段
            e = 0
            while e + 4 <= len(extra):
                hid, hsz = struct.unpack_from("<HH", extra, e)
                if hid == 0x0001:
                    body = extra[e + 4:e + 4 + hsz]
                    b = 0
                    if usize == 0xFFFFFFFF and b + 8 <= len(body):
                        usize = struct.unpack_from("<Q", body, b)[0]
                        b += 8
                    if csize == 0xFFFFFFFF and b + 8 <= len(body):
                        csize = struct.unpack_from("<Q", body, b)[0]
                        b += 8
                    if local_off == 0xFFFFFFFF and b + 8 <= len(body):
                        local_off = struct.unpack_from("<Q", body, b)[0]
                        b += 8
                e += 4 + hsz

            self.entries[name] = ZipEntry(name, method, csize, usize, local_off)
            pos += 46 + nlen + elen + clen

    # -- entry access ----------------------------------------------------
    def entry(self, name: str) -> ZipEntry | None:
        if name in self.entries:
            return self.entries[name]
        # 容忍前导斜杠 / 大小写差异
        norm = name.lstrip("/")
        for k, v in self.entries.items():
            if k.lstrip("/") == norm:
                return v
        low = norm.lower()
        for k, v in self.entries.items():
            if k.lstrip("/").lower() == low:
                return v
        return None

    def names_matching(self, needle: str) -> list[str]:
        return [k for k in self.entries if needle.lower() in k.lower()]

    def _data_offset(self, e: ZipEntry) -> int:
        hdr = self.read(e.local_off, e.local_off + 29)
        if hdr[:4] != b"PK\x03\x04":
            raise RuntimeError(f"bad local header for {e.name}")
        nlen, elen = struct.unpack_from("<HH", hdr, 26)
        return e.local_off + 30 + nlen + elen

    def read_entry(self, name: str, sink=None) -> bytes | int:
        e = self.entry(name)
        if e is None:
            raise KeyError(name)
        off = self._data_offset(e)
        LOG(f"[zip] entry {e.name!r}: method={e.method} csize={human(e.csize)} usize={human(e.usize)}")
        if sink is None:
            raw = self.read(off, off + e.csize - 1) if e.csize else b""
            return _inflate_entry(e, raw)
        # 流式
        if e.method == 0:
            return self.http.stream_range(self.url, off, off + e.csize - 1, sink)
        if e.method == 8:
            d = zlib.decompressobj(-15)
            total = 0

            def _feed(block: bytes) -> None:
                nonlocal total
                out = d.decompress(block)
                if out:
                    sink(out)
                    total += len(out)

            self.http.stream_range(self.url, off, off + e.csize - 1, _feed)
            tail = d.flush()
            if tail:
                sink(tail)
                total += len(tail)
            return total
        raise RuntimeError(f"unsupported zip method {e.method} for {e.name}")


def _inflate_entry(e: ZipEntry, raw: bytes) -> bytes:
    if e.method == 0:
        return raw
    if e.method == 8:
        return zlib.decompress(raw, -15)
    raise RuntimeError(f"unsupported zip method {e.method}")


# --------------------------------------------------------------------------- 容器识别 / 解压

def im4p_payload(data: bytes) -> tuple[str, int, int] | None:
    """返回 (type, payload_off, payload_len)；非 IM4P 返回 None。"""
    if len(data) < 16 or data[:4] != b"IM4P":
        return None
    typ = data[4:8].decode("ascii", "replace")
    hdr_size = struct.unpack_from(">H", data, 8)[0]
    payload_len = struct.unpack_from(">I", data, 12)[0]
    off = hdr_size if 16 <= hdr_size <= 0x1000 else 16
    if off + payload_len > len(data):
        payload_len = len(data) - off
    return typ, off, payload_len


def der_tlv(data: bytes, off: int) -> tuple[int, int, int]:
    """解析一个 DER/BER TLV，返回 (tag, length, payload_offset)。"""
    tag = data[off]
    ln = data[off + 1]
    off += 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(data[off:off + n], "big")
        off += n
    return tag, ln, off


def der_kernel_stream(data: bytes) -> tuple[bytes, str] | None:
    """iOS 18 的 kernelcache 是 DER 包裹的 KernelManagement 容器：
       30 84 <len> / 16 04 "IM4P" / 16 04 "krnl" / 16 xx "KernelManagement_..." /
       04 84 <len> <bvx2 ...> / 30 09 ... / a0 ... kext 元数据
    返回 (LZFSE 流, 名字) 或 None。
    """
    if len(data) < 64 or data[0] != 0x30:
        return None
    try:
        tag, total, p = der_tlv(data, 0)
        if tag != 0x30:
            return None
        end = min(len(data), p + total)
        name = ""
        while p < end:
            tag, ln, q = der_tlv(data, p)
            if tag == 0x16:
                name = data[q:q + ln].decode("ascii", "replace")
            if tag == 0x04 and data[q:q + 4] == b"bvx2":
                return data[q:q + ln], name
            p = q + ln
    except Exception:  # noqa: BLE001
        return None
    return None


def detect_container(data: bytes) -> str:
    if data[:4] in MACHO_MAGICS:
        return MACHO_MAGICS[data[:4]]
    der = der_kernel_stream(data)
    if der is not None:
        return f"DER(KernelManagement:{der[1]})+LZFSE(bvx2)"
    info = im4p_payload(data)
    if info:
        typ, off, _ = info
        magic = data[off:off + 8]
        if magic[:4] == b"bvx2":
            return f"IM4P({typ})+LZFSE(bvx2)"
        if magic[:4] == b"bvx-":
            return f"IM4P({typ})+LZFSE-uncompressed"
        if data[off:off + 8] == b"complzss":
            return f"IM4P({typ})+LZSS(complzss)"
        return f"IM4P({typ})+unknown({magic[:4].hex()})"
    if data[:4] == b"comp" and data[4:8] == b"lzss":
        return "LZSS(complzss)"
    if data[:4] == b"bvx2":
        return "LZFSE(bvx2)"
    return "unknown"


def lzss_decompress(data: bytes) -> bytes:
    if data[:4] != b"comp" or data[4:8] != b"lzss":
        raise ValueError("not complzss")
    usize = struct.unpack_from(">I", data, 12)[0]
    csize = struct.unpack_from(">I", data, 16)[0]
    start = 0x180 if len(data) > 0x180 else 20
    src = data[start:start + csize] if csize else data[start:]
    out = bytearray()
    i = 0
    flags = 0
    while len(out) < usize and i < len(src):
        flags >>= 1
        if flags == 0:
            flags = 0x100 | src[i]
            i += 1
        if flags & 1:
            if i >= len(src):
                break
            out.append(src[i])
            i += 1
        else:
            if i + 1 >= len(src):
                break
            b1, b2 = src[i], src[i + 1]
            i += 2
            pos = ((b2 & 0x0F) << 8) | b1
            length = (b2 >> 4) + 3
            if pos == 0 or pos > len(out):
                raise ValueError(f"lzss bad backref pos={pos} out={len(out)}")
            for _ in range(length):
                out.append(out[-pos])
    return bytes(out[:usize])


def lzfse_decompress(data: bytes) -> bytes:
    try:
        import lzfse  # type: ignore
    except Exception:  # noqa: BLE001
        lzfse = None
    if lzfse is not None:
        out = lzfse.decompress(data)
        if out:
            return out
        raise RuntimeError("lzfse module returned empty")
    raise RuntimeError("no LZFSE decoder available (pip install lzfse)")


def decompress_payload(raw: bytes) -> tuple[bytes | None, str]:
    """返回 (解压结果或 None, 说明)。"""
    kind = detect_container(raw)
    if kind in MACHO_MAGICS.values():
        return raw, f"已是裸 Mach-O ({kind})，无需解压"
    der = der_kernel_stream(raw)
    if der is not None:
        stream, name = der
        return lzfse_decompress(stream), f"DER(KernelManagement:{name}) 内 LZFSE 流解压完成"
    info = im4p_payload(raw)
    if info is None:
        if kind == "LZSS(complzss)":
            return lzss_decompress(raw), "LZSS 解压完成"
        if kind == "LZFSE(bvx2)":
            return lzfse_decompress(raw), "LZFSE 解压完成"
        return None, f"未知容器: {kind}"

    typ, off, plen = info
    payload = raw[off:off + plen]
    magic = payload[:4]
    if magic in (b"bvx2", b"bvx-"):
        return lzfse_decompress(payload), f"IM4P({typ}) 内的 LZFSE 流解压完成"
    if magic == b"comp" and payload[4:8] == b"lzss":
        return lzss_decompress(payload), f"IM4P({typ}) 内的 LZSS 流解压完成"
    if magic in MACHO_MAGICS:
        return payload, f"IM4P({typ}) 内是裸 Mach-O，剥壳完成"
    return None, f"IM4P({typ}) 载荷魔数未知: {magic.hex()}"


# --------------------------------------------------------------------------- appledb / ipsw.me

def appledb_candidates(model: str, build: str, os_str: str, http: HTTP) -> list[dict]:
    """返回候选 {url, ota, type, note} 列表，顺序与 libgrabkernel2 的匹配顺序一致。"""
    out: list[dict] = []
    api = f"https://api.appledb.dev/ios/{os_str};{build}.json"
    status, data, _ = http.get_bytes(api)
    if status == 200:
        try:
            doc = json.loads(data)
            out.extend(_sources_to_candidates(doc.get("sources", []), model, build))
        except Exception as exc:  # noqa: BLE001
            LOG(f"[warn] appledb per-build JSON parse failed: {exc}")
    else:
        LOG(f"[warn] appledb per-build JSON HTTP {status}")

    if out:
        return out

    LOG("[info] per-build JSON 无候选，回退 main.json.xz（LZMA）")
    status, data, _ = http.get_bytes("https://api.appledb.dev/ios/main.json.xz")
    if status != 200:
        LOG(f"[warn] main.json.xz HTTP {status}")
        return out
    try:
        raw = lzma.decompress(data)
        LOG(f"[info] main.json.xz -> {human(len(raw))} JSON")
        db = json.loads(raw)
    except Exception as exc:  # noqa: BLE001
        LOG(f"[warn] main.json.xz 解压/解析失败: {exc}")
        return out
    for item in db if isinstance(db, list) else db.get("firmwares", []):
        if item.get("osStr") == os_str and item.get("build") == build:
            out.extend(_sources_to_candidates(item.get("sources", []), model, build))
            break
    return out


def _sources_to_candidates(sources: list, model: str, build: str) -> list[dict]:
    out: list[dict] = []
    for src in sources:
        if not isinstance(src, dict):
            continue
        if src.get("prerequisiteBuild") is not None:
            continue
        if model not in (src.get("deviceMap") or []):
            continue
        typ = src.get("type")
        if typ not in ("ipsw", "ota"):
            continue
        for link in src.get("links") or []:
            if not link.get("active"):
                continue
            url = link.get("url") or ""
            host = urlsplit(url).hostname or ""
            if host in HOST_DENYLIST:
                continue
            out.append({
                "url": url,
                "ota": typ == "ota",
                "type": typ,
                "size": src.get("size"),
                "hashes": src.get("hashes") or {},
                "preferred": bool(link.get("preferred")),
                "source": "appledb",
            })
            break
    return out


def ipswme_candidates(model: str, build: str, http: HTTP) -> list[dict]:
    out: list[dict] = []
    api = f"https://api.ipsw.me/v4/device/{model}?type=ipsw"
    status, data, _ = http.get_bytes(api)
    if status != 200:
        LOG(f"[warn] ipsw.me HTTP {status}")
        return out
    try:
        doc = json.loads(data)
    except Exception as exc:  # noqa: BLE001
        LOG(f"[warn] ipsw.me JSON parse failed: {exc}")
        return out
    for fw in doc.get("firmwares", []):
        if fw.get("buildid") != build:
            continue
        url = fw.get("url") or ""
        if not url:
            continue
        out.append({"url": url, "ota": False, "type": "ipsw", "size": fw.get("size"),
                    "hashes": {"sha1": fw.get("sha1")}, "preferred": True, "source": "ipsw.me"})
    return out


# --------------------------------------------------------------------------- BuildManifest

def pick_kernelcache(manifest: dict, model: str, boardconfig: str | None) -> dict | None:
    """按 libgrabkernel2 的规则挑选 BuildIdentity 并取 KernelCache 条目。"""
    ids = manifest.get("BuildIdentities") or []
    LOG(f"[manifest] BuildIdentities: {len(ids)} 个")
    chosen = None
    for idx, ident in enumerate(ids):
        info = ident.get("Info") or {}
        variant = info.get("Variant", "")
        dev_class = (info.get("DeviceClass") or "")
        product = (info.get("ProductType") or "")
        man = ident.get("Manifest") or {}
        has_kc = "KernelCache" in man
        LOG(f"  [{idx}] Variant={variant!r} DeviceClass={dev_class!r} ProductType={product!r} KernelCache={'yes' if has_kc else 'no'}")
        if variant.startswith("Research"):
            continue
        if not has_kc:
            continue
        if product and product != model:
            continue
        if boardconfig and dev_class and dev_class.lower() != boardconfig.lower():
            continue
        chosen = ident
        break
    if chosen is None:
        return None
    man = chosen["Manifest"]
    kc = man["KernelCache"]
    out = {
        "path": (kc.get("Info") or {}).get("Path"),
        "digest": kc.get("Digest"),
        "variant": (chosen.get("Info") or {}).get("Variant"),
        "device_class": (chosen.get("Info") or {}).get("DeviceClass"),
        "product": (chosen.get("Info") or {}).get("ProductType"),
        "extra": {},
    }
    for key in ("Ap,SecurePageTableMonitor", "Ap,TrustedExecutionMonitor"):
        if key in man:
            out["extra"][key] = (man[key].get("Info") or {}).get("Path")
    return out


# --------------------------------------------------------------------------- main

def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(8 << 20), b""):
            h.update(block)
    return h.hexdigest()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="libgrabkernel2 链路复刻：抓 BuildManifest + kernelcache")
    ap.add_argument("--model", required=True, help="设备型号，如 iPhone16,1")
    ap.add_argument("--build", required=True, help="系统 build，如 22B83")
    ap.add_argument("--out", default="dist/kc", help="输出目录（默认 dist/kc）")
    ap.add_argument("--os", default="iOS", help="osStr（默认 iOS）")
    ap.add_argument("--boardconfig", default=None, help="可选：boardconfig（如 d22ap），用于 DeviceClass 过滤")
    ap.add_argument("--source", default="appledb,ipswme", help="候选源顺序，逗号分隔：appledb,ipswme")
    ap.add_argument("--with-sptm-txm", action="store_true", help="同时下载 sptm.im4p / txm.im4p")
    ap.add_argument("--timeout", type=float, default=120.0, help="单请求超时秒（默认 120）")
    args = ap.parse_args(argv)

    os.makedirs(args.out, exist_ok=True)
    http = HTTP(timeout=args.timeout)
    t0 = time.time()

    LOG(f"== kc_fetch: model={args.model} build={args.build} os={args.os} out={args.out}")

    candidates: list[dict] = []
    for src in [s.strip() for s in args.source.split(",") if s.strip()]:
        try:
            if src == "appledb":
                candidates.extend(appledb_candidates(args.model, args.build, args.os, http))
            elif src == "ipswme":
                candidates.extend(ipswme_candidates(args.model, args.build, http))
        except Exception as exc:  # noqa: BLE001
            LOG(f"[warn] source {src} failed: {exc}")

    if not candidates:
        LOG("[fatal] 没有拿到任何候选固件 URL")
        return 2

    LOG(f"[info] 候选 {len(candidates)} 个：")
    for i, c in enumerate(candidates):
        LOG(f"  [{i}] {c['type']:4s} ota={c['ota']} size={human(c['size'])} {c['url']}")

    summary: dict = {
        "model": args.model, "build": args.build, "os": args.os,
        "candidates": candidates, "requests": http.requests, "result": None,
    }

    for idx, cand in enumerate(candidates):
        url = cand["url"]
        LOG(f"\n== 尝试候选 [{idx}] {cand['type']} {url}")
        if url.lower().endswith(".aea"):
            LOG("[skip] .aea 是 AEA 加密容器，PartialZip 无法直接解析；记录后跳过")
            continue
        try:
            pz = PartialZip(url, http)
        except Exception as exc:  # noqa: BLE001
            LOG(f"[warn] 打开远程 zip 失败: {exc}")
            continue

        prefix = "AssetData/boot/" if cand["ota"] else ""
        manifest_remote = prefix + "BuildManifest.plist"
        LOG(f"[info] 读取 BuildManifest: {manifest_remote}")
        try:
            man_bytes = pz.read_entry(manifest_remote)
        except Exception as exc:  # noqa: BLE001
            LOG(f"[warn] 取 BuildManifest 失败: {exc}")
            names = pz.names_matching("BuildManifest")
            LOG(f"[info] zip 内匹配 BuildManifest 的条目: {names[:5]}")
            continue

        man_path = os.path.join(args.out, f"BuildManifest_{args.model}_{args.build}.plist")
        with open(man_path, "wb") as f:
            f.write(man_bytes)
        LOG(f"[save] {man_path} ({human(len(man_bytes))}) sha256={hashlib.sha256(man_bytes).hexdigest()}")

        try:
            manifest = plistlib.loads(man_bytes)
        except Exception as exc:  # noqa: BLE001
            LOG(f"[warn] BuildManifest.plist 解析失败: {exc}")
            continue

        kc = pick_kernelcache(manifest, args.model, args.boardconfig)
        if not kc or not kc["path"]:
            LOG("[warn] 未在 BuildManifest 中找到 KernelCache 条目")
            continue
        LOG(f"[manifest] KernelCache.Path = {kc['path']}")
        dg = kc["digest"]
        dg_s = dg.hex() if isinstance(dg, (bytes, bytearray)) else str(dg)
        LOG(f"[manifest] KernelCache.Digest = {dg_s} (Variant={kc['variant']}, DeviceClass={kc['device_class']})")
        for k, v in kc["extra"].items():
            LOG(f"[manifest] {k}.Path = {v}")

        kc_remote = prefix + kc["path"]
        base = os.path.basename(kc["path"]) or "kernelcache.im4p"
        raw_path = os.path.join(args.out, f"{args.model}_{args.build}_{base}")
        LOG(f"[info] 下载 kernelcache: {kc_remote}")
        try:
            with open(raw_path, "wb") as f:
                n = pz.read_entry(kc_remote, sink=f.write)
            LOG(f"[save] {raw_path} ({human(n)})")
        except Exception as exc:  # noqa: BLE001
            LOG(f"[warn] kernelcache 下载失败: {exc}")
            continue

        raw_sha = sha256_file(raw_path)
        LOG(f"[hash] sha256(raw) = {raw_sha}")
        digest_ok = None
        if kc["digest"]:
            try:
                if isinstance(kc["digest"], (bytes, bytearray)):
                    want = bytes(kc["digest"])
                else:
                    want = base64.b64decode(kc["digest"])
                algo = {20: "sha1", 32: "sha256", 48: "sha384", 64: "sha512"}.get(len(want), "sha1")
                h = hashlib.new(algo)
                with open(raw_path, "rb") as f:
                    for block in iter(lambda: f.read(8 << 20), b""):
                        h.update(block)
                digest_ok = (h.digest() == want)
                LOG(f"[verify] BuildManifest Digest ({algo}, {len(want)}B) "
                    f"match={digest_ok} calc={h.hexdigest()}")
            except Exception as exc:  # noqa: BLE001
                LOG(f"[verify] Digest 校验跳过: {exc}")

        with open(raw_path, "rb") as f:
            head = f.read(1 << 20)
        kind = detect_container(head)
        LOG(f"[container] {kind}")

        dec_path = None
        note = ""
        try:
            full = open(raw_path, "rb").read()
            dec, note = decompress_payload(full)
            del full
            if dec is not None:
                dec_path = raw_path + ".dec"
                with open(dec_path, "wb") as f:
                    f.write(dec)
                LOG(f"[decomp] {note}; {human(len(dec))} -> {dec_path}")
                LOG(f"[hash] sha256(dec) = {hashlib.sha256(dec).hexdigest()}")
                if dec[:4] in MACHO_MAGICS:
                    LOG(f"[check] 解压结果是 Mach-O ({MACHO_MAGICS[dec[:4]]})")
            else:
                LOG(f"[decomp] 跳过: {note}")
        except Exception as exc:  # noqa: BLE001
            note = f"解压失败: {exc}"
            LOG(f"[decomp] {note}")

        summary["result"] = {
            "candidate_index": idx,
            "firmware_url": url,
            "ota": cand["ota"],
            "build_manifest": {"path": man_path, "bytes": len(man_bytes),
                               "sha256": hashlib.sha256(man_bytes).hexdigest()},
            "kernelcache": {
                "remote_path": kc_remote,
                "local_path": raw_path,
                "bytes": os.path.getsize(raw_path),
                "sha256": raw_sha,
                "digest_ok": digest_ok,
                "container": kind,
                "decompressed_path": dec_path,
                "decompress_note": note,
            },
            "manifest_variant": kc["variant"],
            "manifest_device_class": kc["device_class"],
        }

        if args.with_sptm_txm:
            for key, path in kc["extra"].items():
                if not path:
                    continue
                try:
                    lp = os.path.join(args.out, os.path.basename(path))
                    with open(lp, "wb") as f:
                        n = pz.read_entry(prefix + path, sink=f.write)
                    LOG(f"[save] {lp} ({human(n)}) sha256={sha256_file(lp)}")
                except Exception as exc:  # noqa: BLE001
                    LOG(f"[warn] {key} 下载失败: {exc}")
        break

    summary["elapsed_s"] = round(time.time() - t0, 1)
    summary["requests"] = http.requests
    js = os.path.join(args.out, f"kc_fetch_{args.model}_{args.build}.json")
    with open(js, "w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)
    LOG(f"\n[summary] {js}")

    if summary["result"] is None:
        LOG("[fatal] 所有候选都失败")
        return 3
    r = summary["result"]["kernelcache"]
    LOG(f"[done] {r['local_path']} {human(r['bytes'])} sha256={r['sha256']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
