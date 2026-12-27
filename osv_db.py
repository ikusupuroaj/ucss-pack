#!/usr/bin/env python3
"""OSV 離線資料庫：判斷掃描需要哪些、查詢已具備哪些、下載更新。

用法：
  osv_db.py missing <sbom.cdx.json>   印出缺少的資料庫（逗號分隔）；SBOM 無法讀取時結束碼 1
  osv_db.py download [ecosystems...]  下載全部或指定類別的離線資料庫（全部約 1.4 GB）
  osv_db.py slim <sbom.cdx.json> <outdir>
                                      在 outdir 建出只含這台主機套件的資料庫（省記憶體）
資料庫位置：$OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY/osv-scalibr/<ecosystem>/all.zip
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import signal
import struct
import sys
import tempfile
import urllib.request
import zipfile
import zlib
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
# 只精簡作業系統類：單筆通報列出大量版本與套件，整筆載入會耗盡記憶體
OS_ECOSYSTEMS = ("Ubuntu", "Debian", "Rocky Linux", "Red Hat", "AlmaLinux", "Alpine")
SOURCE_PROPERTIES = ("syft:metadata:source", "syft:metadata:sourceRpm", "syft:metadata:originPackage")
NAME_VALUE_RE = re.compile(rb'"name"\s*:\s*"((?:[^"\\]|\\.)*)"')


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


def resolve_ecosystems(raw_args: list) -> list:
    """將命令列類別參數（支援逗號與空白分隔、大小寫寬容）對應至 ECOSYSTEMS；無效時拋 ValueError。"""
    if not raw_args:
        return list(ECOSYSTEMS)
    by_lower = {eco.lower(): eco for eco in ECOSYSTEMS}
    selected = []
    seen = set()
    for arg in raw_args:
        parts = str(arg).split(",")
        for part in parts:
            tok = part.strip()
            if not tok:
                raise ValueError(
                    f"生態系類別不可為空（參數 {arg!r}）。有效類別：{', '.join(ECOSYSTEMS)}"
                )
            canonical = by_lower.get(tok.lower())
            if not canonical:
                raise ValueError(
                    f"不支援的 OSV 生態系類別 '{tok}'。有效類別：{', '.join(ECOSYSTEMS)}"
                )
            if canonical not in seen:
                seen.add(canonical)
                selected.append(canonical)
    if not selected:
        raise ValueError(f"請指定至少一個有效類別。有效類別：{', '.join(ECOSYSTEMS)}")
    return selected


def download_all(ecosystems: list = None) -> int:
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))  # 讓暫存檔有機會清掉
    targets = list(ECOSYSTEMS) if ecosystems is None else list(ecosystems)
    base = os.environ.get("UCSS_OSV_DB_BASE_URL", BASE_URL).rstrip("/")
    failed = []
    for i, eco in enumerate(targets, 1):
        print(f"[下載] OSV 離線資料庫 {eco}（{i}/{len(targets)}）", flush=True)
        try:
            download_one(base, cache_dir(), eco)
        except Exception as exc:
            failed.append(eco)
            print(f"[失敗] {eco}：{exc}；保留原有檔案（若有）", flush=True)
    if failed:
        print(f"[警告] 有 {len(failed)} 個資料庫下載失敗：{'、'.join(failed)}")
        return 1
    if len(targets) == len(ECOSYSTEMS):
        print("[完成] OSV 離線資料庫已全部更新（MD5 驗證通過）")
    else:
        print(f"[完成] OSV 離線資料庫已更新：{'、'.join(targets)}（MD5 驗證通過）")
    return 0


def package_names(sbom: dict) -> set:
    """這台主機可能被比對到的套件名稱；寧多勿少，比對用原字串。"""
    names = set()

    def add(value) -> None:
        value = str(value or "")
        if not value:
            return
        names.add(value)
        if value.endswith(".src.rpm"):  # name-version-release.src.rpm
            names.add(value.rsplit("-", 2)[0])

    pending = list(sbom.get("components") or [])
    while pending:
        comp = pending.pop()
        if not isinstance(comp, dict):
            continue
        pending.extend(comp.get("components") or [])
        add(comp.get("name"))
        for prop in comp.get("properties") or []:
            if isinstance(prop, dict) and prop.get("name") in SOURCE_PROPERTIES:
                add(prop.get("value"))
        purl = str(comp.get("purl") or "").split("#", 1)[0]
        path, _, query = purl.partition("?")
        add(unquote(path.rsplit("/", 1)[-1].split("@", 1)[0]))
        for pair in query.split("&"):
            key, _, value = pair.partition("=")
            if key == "upstream":
                for part in unquote(value).split(","):
                    add(part.split("@", 1)[0])
    return names


def clearly_unrelated(raw: bytes, wanted: set) -> bool:
    """不解析 JSON 的快速判斷；只要有一點不確定就回 False，交給完整解析。"""
    body = raw.strip()
    if not (body.startswith(b"{") and body.endswith(b"}")):
        return False
    found = NAME_VALUE_RE.findall(body)
    return bool(found) and not any(n in wanted or b"\\" in n for n in found)


def slim_record(raw: bytes, names: set):
    """回傳要寫入的內容；None＝整筆與這台主機無關。看不懂的一律原樣保留。"""
    try:
        doc = json.loads(raw.decode("utf-8"))
        affected = doc["affected"]
        if not isinstance(affected, list):
            return raw
        kept, flagged = [], None
        for item in affected:
            if not isinstance(item, dict):
                return raw
            if "package" not in item:  # 沒有套件名稱就不可能比對到
                continue
            name = item["package"]["name"]
            if not isinstance(name, str):
                return raw
            if name in names:
                kept.append(item)
            elif flagged is None:
                # OSV-Scanner 只要看到任一套件標為不重要，就把整筆當成不重要；留下標記即可
                extra = item.get("ecosystem_specific")
                if isinstance(extra, dict) and (extra.get("urgency") == "unimportant"
                                                or extra.get("ubuntu_priority") == "negligible"):
                    flagged = {"package": item["package"], "ecosystem_specific": {
                        k: extra[k] for k in ("urgency", "ubuntu_priority") if k in extra}}
    except (ValueError, KeyError, TypeError, RecursionError):
        return raw
    if not kept:
        return None
    doc["affected"] = kept + ([flagged] if flagged else [])
    return json.dumps(doc, separators=(",", ":")).encode("ascii")


def slim_zip(src: str, dest: str, names: set) -> None:
    wanted = {n.encode("utf-8", "surrogatepass") for n in names}
    with zipfile.ZipFile(src) as zin, zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED, compresslevel=1) as zout:
        for info in zin.infolist():
            raw = zin.read(info)  # 一次只放一筆；CRC 不符會拋例外
            if clearly_unrelated(raw, wanted):
                continue
            out = slim_record(raw, names)
            if out is not None:
                zout.writestr(info.filename, out)


def slim(sbom_path: str, outdir: str, root: str = "") -> None:
    """作業系統類且 SBOM 需要的精簡；其他已有的資料庫用符號連結指向原檔。"""
    root = root or cache_dir()
    with open(sbom_path, encoding="utf-8", errors="replace") as f:
        sbom = json.load(f)
    need = required_ecosystems(sbom)
    names = package_names(sbom)
    base = os.path.join(root, "osv-scalibr")
    present = os.listdir(base) if os.path.isdir(base) else []
    for eco in sorted(set(present) | set(need)):
        src = db_path(root, eco)
        if eco not in need and not os.path.isfile(src):
            continue
        dest = db_path(outdir, eco)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        if eco in need and eco in OS_ECOSYSTEMS:
            slim_zip(src, dest, names)
        else:
            if eco in need:
                with zipfile.ZipFile(src) as zf:
                    bad = zf.testzip()
                    if bad is not None:
                        raise zipfile.BadZipFile(f"{eco}: damaged entry {bad}")
            os.symlink(os.path.abspath(src), dest)


def main(argv: list) -> int:
    if argv and argv[0] == "download":
        try:
            targets = resolve_ecosystems(argv[1:])
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        return download_all(targets)
    if len(argv) == 2 and argv[0] == "missing":
        try:
            with open(argv[1], encoding="utf-8", errors="replace") as f:
                need = required_ecosystems(json.load(f))
        except (OSError, ValueError, AttributeError, TypeError):
            return 1
        have = status()
        print(",".join(eco for eco in need if not have[eco]["present"]))
        return 0
    if len(argv) == 3 and argv[0] == "slim":
        # 結束碼 3＝資料庫損壞（完整資料庫也不能用）；其他錯誤非 0，呼叫端改用完整資料庫
        try:
            slim(argv[1], argv[2])
        except (zipfile.BadZipFile, zlib.error, EOFError, struct.error) as exc:
            print(f"OSV 離線資料庫損壞：{exc!r}", file=sys.stderr)
            return 3
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
