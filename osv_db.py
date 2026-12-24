#!/usr/bin/env python3
"""OSV 離線資料庫：判斷掃描需要哪些、查詢已具備哪些、下載更新。

用法：
  osv_db.py missing <sbom.cdx.json>   印出缺少的資料庫（逗號分隔）；SBOM 無法讀取時結束碼 1
  osv_db.py download                  下載全部資料庫（約 1.4 GB）
資料庫位置：$OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY/osv-scalibr/<ecosystem>/all.zip
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import signal
import sys
import tempfile
import urllib.request
import zipfile
from datetime import datetime, timedelta, timezone
from urllib.parse import quote, unquote

BASE_URL = "https://osv-vulnerabilities.storage.googleapis.com"
TZ_TPE = timezone(timedelta(hours=8))

# purl 前綴 -> OSV ecosystem
PURL_ECOSYSTEMS = (
    ("deb/ubuntu", "Ubuntu"), ("deb/debian", "Debian"), ("rpm/rocky", "Rocky Linux"),
    ("rpm/redhat", "Red Hat"), ("rpm/almalinux", "AlmaLinux"), ("apk/alpine", "Alpine"),
    ("pypi", "PyPI"), ("npm", "npm"), ("golang", "Go"), ("maven", "Maven"),
    ("cargo", "crates.io"), ("gem", "RubyGems"), ("composer", "Packagist"), ("nuget", "NuGet"),
)
ECOSYSTEMS = tuple(eco for _, eco in PURL_ECOSYSTEMS)


def cache_dir() -> str:
    return os.environ.get("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY") or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "cache", "osv")


def db_path(root: str, eco: str) -> str:
    return os.path.join(root, "osv-scalibr", eco, "all.zip")


def required_ecosystems(sbom: dict) -> list:
    found = set()
    for comp in sbom.get("components") or []:
        purl = unquote(str(comp.get("purl") or "")).lower() if isinstance(comp, dict) else ""
        for prefix, eco in PURL_ECOSYSTEMS:
            if purl.startswith(f"pkg:{prefix}/"):
                found.add(eco)
    return [eco for eco in ECOSYSTEMS if eco in found]


def status(root: str = "") -> dict:
    out = {}
    for eco in ECOSYSTEMS:
        try:
            st = os.stat(db_path(root or cache_dir(), eco))
        except OSError:
            st = None
        present = bool(st and st.st_size > 0)
        date = datetime.fromtimestamp(st.st_mtime, TZ_TPE).strftime("%Y-%m-%d") if present else ""
        out[eco] = {"present": present, "updated_date": date}
    return out


def download_one(base: str, root: str, eco: str) -> None:
    """下載到暫存檔，MD5 與 zip 都通過才取代舊檔。"""
    dest = db_path(root, eco)
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".all-", suffix=".tmp", dir=os.path.dirname(dest))
    try:
        digest = hashlib.md5()
        with os.fdopen(fd, "wb") as out, urllib.request.urlopen(f"{base}/{quote(eco)}/all.zip", timeout=60) as resp:
            hashes = ",".join(resp.headers.get_all("x-goog-hash") or [])
            while True:
                chunk = resp.read(1 << 20)
                if not chunk:
                    break
                digest.update(chunk)
                out.write(chunk)
        expected = next((h.strip()[4:] for h in hashes.split(",") if h.strip().startswith("md5=")), "")
        if not expected:
            raise ValueError("伺服器未提供 MD5，無法核對")
        if base64.b64encode(digest.digest()).decode() != expected:
            raise ValueError("MD5 不符（下載不完整或檔案損壞）")
        with zipfile.ZipFile(tmp):
            pass
        os.chmod(tmp, 0o644)
        os.replace(tmp, dest)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def download_all() -> int:
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))  # 讓暫存檔有機會清掉
    base = os.environ.get("UCSS_OSV_DB_BASE_URL", BASE_URL).rstrip("/")
    failed = []
    for i, eco in enumerate(ECOSYSTEMS, 1):
        print(f"[下載] OSV 離線資料庫 {eco}（{i}/{len(ECOSYSTEMS)}）", flush=True)
        try:
            download_one(base, cache_dir(), eco)
        except Exception as exc:
            failed.append(eco)
            print(f"[失敗] {eco}：{exc}；保留原有檔案（若有）", flush=True)
    if failed:
        print(f"[警告] 有 {len(failed)} 個資料庫下載失敗：{'、'.join(failed)}")
        return 1
    print("[完成] OSV 離線資料庫已全部更新（MD5 驗證通過）")
    return 0


def main(argv: list) -> int:
    if argv[:1] == ["download"]:
        return download_all()
    if len(argv) == 2 and argv[0] == "missing":
        try:
            with open(argv[1], encoding="utf-8", errors="replace") as f:
                need = required_ecosystems(json.load(f))
        except (OSError, ValueError, AttributeError, TypeError):
            return 1
        have = status()
        print(",".join(eco for eco in need if not have[eco]["present"]))
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
