#!/usr/bin/env python3
"""
ucss-pack v0.3.9 — report_gen.py
Pure Python standard-library report & diff generator.
- Zero external dependencies, zero hardcoded CVE IDs or kernel module names.
- Single-file 5-tab HTML report (Canonical/Vanilla palette per DESIGN.md).
- Per-target unique ID (target_uid) matching across historical reports.
- Package diff from Syft CycloneDX SBOM (upgraded/changed, added, removed).
- Per-engine breakdowns (Trivy / Grype / OSV), tool versions, and lazy-loaded summary.json diff.
- Official Canonical announcement & tool documentation links.
"""
import csv
import glob
import hashlib
import html
import json
import os
import re
import shutil
import sqlite3
import sys
import tempfile
import urllib.parse
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from functools import cmp_to_key

_PACK_DIR_DEFAULT = os.path.dirname(os.path.abspath(__file__))
if _PACK_DIR_DEFAULT not in sys.path:
    sys.path.insert(0, _PACK_DIR_DEFAULT)

import pro_probe  # noqa: E402
import ubuntu_status  # noqa: E402

REPORT_VERSION = "v0.3.9"
SCHEMA_VERSION = 3
SCHEMA_MISMATCH_MSG = "計算方式已更新，請以新版重新掃描作為基準"
TZ_TPE = timezone(timedelta(hours=8))
SEV_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NEGLIGIBLE": 0, "UNKNOWN": 0}
KIND_LABEL = {
    "host-collected": "離線採集",
    "local-host": "本機掃描",
    "container-tar": "容器映像 (.tar)",
}
FIX_STATUS_LABELS = {
    "available": "一般更新可修",
    "pro": "需 Ubuntu Pro",
    "none": "目前沒有修補",
    "unknown": "未確認",
    "not_affected": "官方判定已修補",
    "rejected": "已撤銷 CVE（不計入待處理）",
}
FIX_SOURCE_LABELS = {
    "canonical_osv": "Canonical 官方",
    "ubuntu_db_missing": "無官方索引",
    "ubuntu_db_corrupted": "官方索引損壞",
    "ubuntu_version_unknown": "版本未確認",
    "engine": "依引擎回報",
    "osv_rejected": "OSV 已撤銷",
}
NON_UBUNTU_FIX_NOTE = "Canonical 官方資料只涵蓋 Ubuntu，此主機的修補狀態以掃描引擎結果為準"


def resolve_ubuntu_db_path(ubuntu_db: str = "", cache_dir: str = "") -> str:
    if (ubuntu_db or "").strip():
        return os.path.abspath(ubuntu_db.strip())
    env_db = os.environ.get("UCSS_UBUNTU_DB", "").strip()
    if env_db:
        return os.path.abspath(env_db)
    cdir = (cache_dir or "").strip() or os.environ.get("SCANPACK_CACHE_DIR", "").strip() or os.path.join(_PACK_DIR_DEFAULT, "cache")
    return os.path.join(os.path.abspath(cdir), "ubuntu", "status.sqlite")


def now_tpe() -> str:
    return datetime.now(TZ_TPE).strftime("%Y-%m-%d %H:%M:%S CST (+0800)")


def today_tpe() -> str:
    return datetime.now(TZ_TPE).strftime("%Y-%m-%d")


def get_scan_mode() -> str:
    val = os.environ.get("UCSS_OFFLINE", "").strip().lower()
    return "offline" if val in ("1", "true", "yes", "offline") else "online"


def normalize_scan_mode(val) -> str:
    """Normalize a scan_mode string or summary dict to 'online', 'offline', or ''."""
    raw = val.get("scan_mode") if isinstance(val, dict) else val
    s = str(raw or "").strip().lower()
    return s if s in ("online", "offline") else ""


def _scanner_db_date(engine: str) -> str:
    """Trivy/Grype 漏洞資料庫日期（YYYY-MM-DD）；只看資料庫檔本身，掃描快取不算。取不到回空字串。"""
    var, name = {"trivy": ("TRIVY_CACHE_DIR", "trivy.db"), "grype": ("GRYPE_DB_CACHE_DIR", "vulnerability.db")}[engine]
    cache = os.environ.get("SCANPACK_CACHE_DIR") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "cache")
    root = os.environ.get(var) or os.path.join(cache, engine)
    if engine == "trivy":
        meta = load_json_safe(os.path.join(root, "db", "metadata.json"))
        updated = str(meta.get("UpdatedAt") or "")[:10] if isinstance(meta, dict) else ""
        if re.match(r"^\d{4}-\d{2}-\d{2}$", updated):
            return updated
    mtimes = []
    for dirpath, _dirs, files in os.walk(root):
        if name in files:
            try:
                mtimes.append(os.path.getmtime(os.path.join(dirpath, name)))
            except OSError:
                pass
    return datetime.fromtimestamp(max(mtimes), TZ_TPE).strftime("%Y-%m-%d") if mtimes else ""


def _grype_db_built(raw_dir: str) -> str:
    """掃描當下 Grype 寫進結果檔尾端的資料庫建置日；取不到回空字串。"""
    days = []
    for path in glob.glob(os.path.join(glob.escape(raw_dir), "*-grype.json")) if raw_dir else []:
        try:
            with open(path, "rb") as f:
                f.seek(max(0, os.path.getsize(path) - 262144))
                days += re.findall(rb'"built"\s*:\s*"(\d{4}-\d{2}-\d{2})T', f.read())[-1:]
        except OSError:
            pass
    return min(days).decode() if days else ""


def build_offline_notice(scan_mode: str, guard, today_str: str = "", raw_dir: str = "") -> list:
    """離線報告頂端要顯示的幾行字；線上掃描回空清單。"""
    if scan_mode != "offline":
        return []
    if not isinstance(guard, dict):
        lines = ["離線標記（舊版未強制）"]
    else:
        blocked = [b for b in (guard.get("blocked") or []) if isinstance(b, dict)]
        total = guard.get("blocked_total") or 0
        if total:
            hosts = "、".join(f"{b.get('host')}:{b.get('port')}（{b.get('count')} 次）" for b in blocked)
            lines = [f"離線模式：已攔截 {total} 次對外連線（{hosts}）"]
        elif guard.get("active") is True:
            lines = ["離線模式：未偵測到經由代理的 HTTP／HTTPS 對外連線"]
        else:
            lines = []
        if guard.get("active") is not True:
            lines.append("離線模式：攔截程式未正常結束，對外連線紀錄可能不完整")
    ref = datetime.strptime((today_str or "").strip() or today_tpe(), "%Y-%m-%d").date()
    for engine, label in (("trivy", "Trivy"), ("grype", "Grype")):
        day = (_grype_db_built(raw_dir) if engine == "grype" else "") or _scanner_db_date(engine)
        try:
            age = (ref - datetime.strptime(day, "%Y-%m-%d").date()).days
        except ValueError:
            lines.append(f"{label} 資料庫日期：未確認")
            continue
        warn = "（已超過 7 天，請在可連網的環境更新資料庫後再帶入）" if age > 7 else ""
        lines.append(f"{label} 資料庫日期：{day}{warn}")
    return lines


KILLED_REASONS = ("killed_137", "exit_137")  # exit_137 是舊報告的寫法
KILLED_TEXT = "被系統中斷，可能是記憶體不足"


def engine_reason_text(reason: str) -> str:
    """OSV 離線資料庫與被系統中斷的代碼轉成白話；其他代碼原樣回傳。"""
    if reason in KILLED_REASONS:
        return KILLED_TEXT
    if reason.startswith("offline_db_missing:"):
        return "缺少 OSV 離線資料庫：" + reason.split(":", 1)[1].replace(",", "、")
    if reason == "offline_db_unknown":
        return "無法判斷需要哪些 OSV 離線資料庫"
    if reason == "offline_db_error":
        return "OSV 離線資料庫缺漏或無法讀取"
    return reason


def collect_db_metadata(cache_dir: str = "", root_dir: str = "", ubuntu_db: str = "", today_str: str = "") -> dict:
    """Collect latest mtime of each engine's DB under cache/, Ubuntu OSV index freshness, and optional root manifest.json."""
    root = os.path.abspath(root_dir or os.environ.get("PACK_DIR") or os.path.dirname(os.path.abspath(__file__)))
    cdir = os.path.abspath(cache_dir or os.environ.get("SCANPACK_CACHE_DIR") or os.path.join(root, "cache"))

    manifest_packaged_at = ""
    manifest_engines = {}
    manifest_path = os.path.join(root, "manifest.json")
    manifest = load_json_safe(manifest_path)
    if isinstance(manifest, dict):
        manifest_packaged_at = str(
            manifest.get("packaged_at")
            or manifest.get("created_at")
            or manifest.get("generated_at")
            or ""
        ).strip()
        if isinstance(manifest.get("databases"), dict):
            manifest_engines = manifest["databases"]
        elif isinstance(manifest.get("db_dates"), dict):
            manifest_engines = manifest["db_dates"]

    env_dirs = {
        "trivy": os.environ.get("TRIVY_CACHE_DIR") or os.path.join(cdir, "trivy"),
        "grype": os.environ.get("GRYPE_DB_CACHE_DIR") or os.path.join(cdir, "grype"),
        "osv": os.environ.get("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY") or os.path.join(cdir, "osv"),
    }
    now_ts = datetime.now(timezone.utc).timestamp()
    engines_meta = {}

    for eng, edir in env_dirs.items():
        max_mtime = 0.0
        file_count = 0
        if edir and os.path.isdir(edir):
            for dirpath, _dirnames, filenames in os.walk(edir):
                for fn in filenames:
                    if fn.startswith("."):
                        continue
                    fp = os.path.join(dirpath, fn)
                    try:
                        st = os.stat(fp)
                        if st.st_size > 0:
                            file_count += 1
                            if st.st_mtime > max_mtime:
                                max_mtime = st.st_mtime
                    except OSError:
                        pass
        if max_mtime > 0:
            dt = datetime.fromtimestamp(max_mtime, TZ_TPE)
            age_days = max(0, int((now_ts - max_mtime) // 86400))
            engines_meta[eng] = {
                "present": True,
                "file_count": file_count,
                "updated_at": dt.strftime("%Y-%m-%d %H:%M:%S CST (+0800)"),
                "updated_date": dt.strftime("%Y-%m-%d"),
                "updated_ts": int(max_mtime),
                "age_days": age_days,
                "manifest_date": str(manifest_engines.get(eng) or ""),
            }
        else:
            engines_meta[eng] = {
                "present": False,
                "file_count": 0,
                "updated_at": "",
                "updated_date": "",
                "updated_ts": None,
                "age_days": None,
                "manifest_date": str(manifest_engines.get(eng) or ""),
            }

    if (ubuntu_db or "").strip():
        ub_db_path = os.path.abspath(ubuntu_db.strip())
    elif os.environ.get("UCSS_UBUNTU_DB", "").strip():
        ub_db_path = os.path.abspath(os.environ["UCSS_UBUNTU_DB"].strip())
    else:
        ub_db_path = os.path.join(cdir, "ubuntu", "status.sqlite")

    ref_today = (today_str or "").strip() or today_tpe()
    with ubuntu_status.UbuntuStatusDB(db_path=ub_db_path) as udb:
        if udb.is_available():
            umeta = udb.get_meta()
            data_date = str(umeta.get("data_date") or "").strip()
            updated_at = str(umeta.get("updated_at") or "").strip()
            updated_date = data_date or (updated_at[:10] if re.match(r"^\d{4}-\d{2}-\d{2}", updated_at) else "")
            age_days = None
            if updated_date:
                try:
                    d_ref = datetime.strptime(ref_today, "%Y-%m-%d").date()
                    d_dat = datetime.strptime(updated_date, "%Y-%m-%d").date()
                    age_days = max(0, (d_ref - d_dat).days)
                except ValueError:
                    age_days = None
            if age_days is None:
                try:
                    st = os.stat(ub_db_path)
                    age_days = max(0, int((now_ts - st.st_mtime) // 86400))
                    if not updated_date:
                        updated_date = datetime.fromtimestamp(st.st_mtime, TZ_TPE).strftime("%Y-%m-%d")
                except OSError:
                    age_days = 0
            freshness = "ok" if age_days <= 7 else "stale"
            ubuntu_meta = {
                "present": True,
                "status": freshness,
                "freshness": freshness,
                "data_date": data_date or updated_date,
                "updated_date": updated_date,
                "updated_at": updated_at,
                "max_modified": str(umeta.get("max_modified") or ""),
                "cve_files_count": int(umeta.get("cve_files_count") or 0),
                "rows_count": int(umeta.get("rows_count") or 0),
                "age_days": age_days,
                "manifest_date": str(manifest_engines.get("ubuntu") or ""),
            }
        else:
            is_corrupted = bool(getattr(udb, "corrupted", False)) or (bool(udb.error) and udb.error != "missing")
            st_label = "corrupted" if is_corrupted else "missing"
            file_present = os.path.isfile(ub_db_path) and os.path.getsize(ub_db_path) > 0
            ubuntu_meta = {
                "present": file_present if is_corrupted else False,
                "status": st_label,
                "freshness": st_label,
                "data_date": "",
                "updated_date": "",
                "updated_at": "",
                "max_modified": "",
                "cve_files_count": 0,
                "rows_count": 0,
                "age_days": None,
                "error": str(getattr(udb, "error", "") or st_label),
                "manifest_date": str(manifest_engines.get("ubuntu") or ""),
            }

    engines_meta["ubuntu"] = ubuntu_meta
    return {
        "manifest_packaged_at": manifest_packaged_at,
        "engines": engines_meta,
        "ubuntu": ubuntu_meta,
    }


def compact_db_metadata(db_meta: dict) -> dict:
    if not isinstance(db_meta, dict):
        return {"manifest_packaged_at": "", "engines": {}, "ubuntu": {"present": False, "status": "missing", "freshness": "missing", "updated_date": "", "age_days": None}}
    engines = {}
    for eng in ("trivy", "grype", "osv"):
        info = (db_meta.get("engines") or {}).get(eng) or {}
        engines[eng] = {
            "present": bool(info.get("present")),
            "updated_date": info.get("updated_date") or "",
            "age_days": info.get("age_days"),
        }
    uinfo = db_meta.get("ubuntu") or (db_meta.get("engines") or {}).get("ubuntu") or {}
    ucompact = {
        "present": bool(uinfo.get("present")),
        "status": uinfo.get("status") or ("ok" if uinfo.get("present") else "missing"),
        "freshness": uinfo.get("freshness") or uinfo.get("status") or ("ok" if uinfo.get("present") else "missing"),
        "data_date": uinfo.get("data_date") or uinfo.get("updated_date") or "",
        "updated_date": uinfo.get("updated_date") or "",
        "age_days": uinfo.get("age_days"),
    }
    if uinfo.get("error"):
        ucompact["error"] = str(uinfo.get("error") or "")
    engines["ubuntu"] = ucompact
    return {
        "manifest_packaged_at": db_meta.get("manifest_packaged_at") or "",
        "engines": engines,
        "ubuntu": ucompact,
    }


def norm_id(vid: str) -> str:
    if not vid:
        return ""
    for pfx in ("UBUNTU-", "DEBIAN-", "ALPINE-"):
        if vid.startswith(pfx + "CVE-"):
            return vid[len(pfx):]
    return vid


def norm_sev(s: str) -> str:
    if not s:
        return "UNKNOWN"
    u = s.upper()
    return u if u in SEV_ORDER else "UNKNOWN"


_SEMVER_PRE_RE = re.compile(
    r"-(?=(?:alpha|beta|rc|dev|pre|canary|nightly|snapshot)(?:[.\-\d]|$))",
    re.IGNORECASE,
)
_LEADING_V_RE = re.compile(r"^[vV](?=\d)")


def csv_safe(val) -> str:
    """Neutralize CSV formula injection by prefixing risky leading characters with a single quote."""
    s = "" if val is None else str(val)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def _atomic_write(path: str, writer_fn, encoding: str = "utf-8", newline=None):
    """Write atomically via a same-directory temp file and os.replace()."""
    abs_path = os.path.abspath(path)
    parent = os.path.dirname(abs_path)
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(
        prefix=".tmp_",
        suffix=os.path.splitext(abs_path)[1],
        dir=parent,
    )
    try:
        with os.fdopen(fd, "w", encoding=encoding, newline=newline) as f:
            writer_fn(f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, abs_path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _split_ver(ver: str):
    """Split version into (epoch: int, upstream: str, revision: str)."""
    s = (ver or "").strip()
    s = _LEADING_V_RE.sub("", s)
    epoch = 0
    if ":" in s:
        ep_str, rest = s.split(":", 1)
        if ep_str.isdigit():
            epoch = int(ep_str)
            s = rest
    s = _SEMVER_PRE_RE.sub("~", s)
    if "-" in s:
        upstream, revision = s.rsplit("-", 1)
    else:
        upstream, revision = s, ""
    return epoch, upstream, revision


def _dpkg_char_order(c: str) -> int:
    if c == "~":
        return -1
    if c.isalpha() and c.isascii():
        return ord(c)
    return ord(c) + 256


def _cmp_ver_part(a: str, b: str) -> int:
    ia, ib = 0, 0
    la, lb = len(a), len(b)
    while ia < la or ib < lb:
        while (ia < la and not a[ia].isdigit()) or (ib < lb and not b[ib].isdigit()):
            ca = _dpkg_char_order(a[ia]) if (ia < la and not a[ia].isdigit()) else 0
            cb = _dpkg_char_order(b[ib]) if (ib < lb and not b[ib].isdigit()) else 0
            if ca != cb:
                return -1 if ca < cb else 1
            if ia < la and not a[ia].isdigit():
                ia += 1
            if ib < lb and not b[ib].isdigit():
                ib += 1
        ja = ia
        while ja < la and a[ja].isdigit():
            ja += 1
        jb = ib
        while jb < lb and b[jb].isdigit():
            jb += 1
        na = int(a[ia:ja]) if ja > ia else 0
        nb = int(b[ib:jb]) if jb > ib else 0
        if na != nb:
            return -1 if na < nb else 1
        ia, ib = ja, jb
    return 0


def ver_cmp(a: str, b: str) -> int:
    """Compare two package versions (Debian/Ubuntu/RPM/APK/SemVer). Returns -1, 0, or 1."""
    ea, ua, ra = _split_ver(a)
    eb, ub, rb = _split_ver(b)
    if ea != eb:
        return -1 if ea < eb else 1
    c = _cmp_ver_part(ua, ub)
    if c != 0:
        return c
    return _cmp_ver_part(ra, rb)


def _split_dpkg_ver(ver: str):
    """Split Debian version per Policy §5.6.12 into (epoch: int, upstream: str, revision: str)."""
    s = (ver or "").strip()
    epoch = 0
    if ":" in s:
        ep_str, rest = s.split(":", 1)
        if ep_str.isdigit():
            epoch = int(ep_str)
            s = rest
    if "-" in s:
        upstream, revision = s.rsplit("-", 1)
    else:
        upstream, revision = s, ""
    return epoch, upstream, revision


def dpkg_ver_cmp(a: str, b: str) -> int:
    """Compare two Debian/Ubuntu package versions strictly per Debian Policy §5.6.12. Returns -1, 0, or 1."""
    ea, ua, ra = _split_dpkg_ver(a)
    eb, ub, rb = _split_dpkg_ver(b)
    if ea != eb:
        return -1 if ea < eb else 1
    c = _cmp_ver_part(ua, ub)
    if c != 0:
        return c
    return _cmp_ver_part(ra, rb)


_COMMIT_HASH_RE = re.compile(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}")


def _is_commit_hash(v: str) -> bool:
    """Return True if v looks like a Git commit hash (40/64 hex chars or git: ref)."""
    s = (v or "").strip()
    if not s:
        return False
    if _COMMIT_HASH_RE.fullmatch(s):
        return True
    return s.lower().startswith("git:")


def _clean_fixed_display(fixed_ver: str, installed_ver: str = "") -> str:
    """Strip redundant leading '0:' epoch from fixed_ver when installed_ver has no epoch."""
    fv = (fixed_ver or "").strip()
    iv = (installed_ver or "").strip()
    if fv.startswith("0:") and ":" not in iv:
        return fv[2:]
    return fv


def is_valid_fixed(fixed_ver: str, installed_ver: str = "", use_dpkg: bool = False) -> bool:
    """Return True iff fixed_ver is non-empty, not a commit hash, and strictly greater than installed_ver."""
    fv = (fixed_ver or "").strip()
    if not fv or _is_commit_hash(fv):
        return False
    iv = (installed_ver or "").strip()
    cmp_fn = dpkg_ver_cmp if use_dpkg else ver_cmp
    if iv and cmp_fn(fv, iv) <= 0:
        return False
    return True


def _extract_major_version(ver: str):
    """Extract (epoch, major_int) from a version string for same-major upgrade selection."""
    s = (ver or "").strip()
    s = _LEADING_V_RE.sub("", s)
    if not s:
        return None
    epoch = 0
    if ":" in s:
        ep_str, rest = s.split(":", 1)
        if ep_str.isdigit():
            epoch = int(ep_str)
            s = rest
    m = re.match(r"(\d+)", s)
    if not m:
        return None
    return (epoch, int(m.group(1)))


def select_nearest_fixed(
    candidates,
    installed_ver: str = "",
    *,
    use_dpkg: bool = False,
    is_meta: bool = False,
) -> tuple:
    """P1-1 Step 1 (single CVE): pick nearest safe fixed version from all candidates.

    Prefer the lowest valid candidate within the same major version as installed_ver.
    If none exists in the same major version, pick the lowest valid candidate overall
    and return cross_major=True.
    Returns (chosen_version: str, cross_major: bool).
    """
    iv = (installed_ver or "").strip()
    valid = []
    seen = set()
    for raw_c in (candidates or ()):
        c = str(raw_c or "").strip()
        if not c or _is_commit_hash(c):
            continue
        if not is_meta and not is_valid_fixed(c, iv, use_dpkg=use_dpkg):
            continue
        if c not in seen:
            seen.add(c)
            valid.append(c)

    if not valid:
        return ("", False)

    cmp_fn = dpkg_ver_cmp if use_dpkg else ver_cmp
    inst_major = _extract_major_version(iv) if iv else None
    if inst_major is not None:
        same_major = [c for c in valid if _extract_major_version(c) == inst_major]
        if same_major:
            chosen = min(same_major, key=cmp_to_key(cmp_fn))
            return (_clean_fixed_display(chosen, iv), False)
        chosen = min(valid, key=cmp_to_key(cmp_fn))
        cand_major = _extract_major_version(chosen)
        is_cross = (cand_major is not None and cand_major != inst_major)
        return (_clean_fixed_display(chosen, iv), is_cross)

    chosen = min(valid, key=cmp_to_key(cmp_fn))
    return (_clean_fixed_display(chosen, iv), False)


def pick_best_fixed(a: str, b: str, installed: str = "", use_dpkg: bool = False) -> str:
    """Select the higher valid fixed version using semantic ver_cmp() or dpkg_ver_cmp()."""
    a = (a or "").strip()
    b = (b or "").strip()
    if installed:
        if a and not is_valid_fixed(a, installed, use_dpkg=use_dpkg):
            a = ""
        if b and not is_valid_fixed(b, installed, use_dpkg=use_dpkg):
            b = ""
    if not a:
        return b
    if not b:
        return a
    cmp_fn = dpkg_ver_cmp if use_dpkg else ver_cmp
    return a if cmp_fn(a, b) >= 0 else b


def load_json_safe(path: str):
    if not path:
        return None
    try:
        if not os.path.exists(path) or os.path.getsize(path) == 0:
            return None
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            raw = f.read()
    except OSError:
        return None
    if not raw.strip():
        return None
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        try:
            dec = json.JSONDecoder()
            obj, _ = dec.raw_decode(raw.lstrip())
            return obj
        except (json.JSONDecodeError, ValueError):
            return None


def load_exceptions(path: str) -> list:
    if not path or not os.path.exists(path):
        return []
    data = load_json_safe(path)
    if isinstance(data, list):
        return data
    if isinstance(data, dict) and isinstance(data.get("exceptions"), list):
        return data["exceptions"]
    return []


ENGINE_STATUS_LABELS = {
    "ok": "正常",
    "failed": "失敗",
    "skipped": "略過",
    "not_selected": "未執行",
    "no_record": "無執行紀錄",
}
ENGINE_DISPLAY_NAMES = {
    "trivy": "Trivy",
    "syft": "Syft",
    "grype": "Grype",
    "osv": "OSV-Scanner",
}
INCOMPLETE_ENGINE_STATUSES = {"failed", "skipped", "no_record"}


def validate_engine_output(engine: str, data) -> bool:
    """Validate minimal real-world JSON structure for each scanner engine (including zero-finding outputs)."""
    if not isinstance(data, dict):
        return False
    if engine == "trivy":
        return (
            type(data.get("SchemaVersion")) is int
            and isinstance(data.get("ArtifactName"), str)
            and ("Results" not in data or data["Results"] is None or isinstance(data["Results"], list))
        )
    if engine == "grype":
        return (
            isinstance(data.get("matches"), list)
            and (isinstance(data.get("descriptor"), dict) or isinstance(data.get("source"), dict))
        )
    if engine == "osv":
        return (
            "results" in data
            and (data["results"] is None or isinstance(data["results"], list))
            and "error" not in data
        )
    if engine == "syft":
        return (
            data.get("bomFormat") == "CycloneDX"
            and isinstance(data.get("specVersion"), str)
            and ("components" not in data or isinstance(data["components"], list))
        )
    return False


def verify_target_engines(raw_dir: str, target_name: str) -> dict:
    """Verify per-engine execution records against actual output files in raw_dir."""
    eng_files = {
        "trivy": os.path.join(raw_dir, f"{target_name}-trivy.json"),
        "syft": os.path.join(raw_dir, f"{target_name}.cdx.json"),
        "grype": os.path.join(raw_dir, f"{target_name}-grype.json"),
        "osv": os.path.join(raw_dir, f"{target_name}-osv.json"),
    }
    meta_path = os.path.join(raw_dir, f"{target_name}-engines.json")
    meta = load_json_safe(meta_path)
    has_record = isinstance(meta, dict)
    engines = {}
    incomplete_engines = []

    for eng in ("trivy", "syft", "grype", "osv"):
        out_path = eng_files[eng]
        rec = meta.get(eng) if (has_record and isinstance(meta.get(eng), dict)) else None
        if rec is not None:
            st = str(rec.get("status") or "").strip()
            ec = rec.get("exit_code")
            reason = str(rec.get("reason") or "").strip()
            if st not in ("ok", "failed", "skipped", "not_selected"):
                st = "failed"
                reason = reason or "invalid_status"
            if st == "ok":
                parsed = load_json_safe(out_path)
                if parsed is None:
                    st = "failed"
                    reason = "invalid_or_missing_output"
                elif not validate_engine_output(eng, parsed):
                    st = "failed"
                    reason = "invalid_output_schema"
            engines[eng] = {"status": st, "exit_code": ec, "reason": reason}
        else:
            if os.path.exists(out_path):
                parsed = load_json_safe(out_path)
                if parsed is None:
                    engines[eng] = {"status": "failed", "exit_code": None, "reason": "invalid_or_missing_output"}
                elif not validate_engine_output(eng, parsed):
                    engines[eng] = {"status": "failed", "exit_code": None, "reason": "invalid_output_schema"}
                else:
                    engines[eng] = {"status": "ok", "exit_code": 0, "reason": ""}
            else:
                engines[eng] = {"status": "no_record", "exit_code": None, "reason": "no_engine_record"}

        if engines[eng]["status"] in INCOMPLETE_ENGINE_STATUSES:
            incomplete_engines.append(eng)

    return {
        "has_record": has_record,
        "engines": engines,
        "scan_incomplete": bool(incomplete_engines),
        "incomplete_engines": incomplete_engines,
    }


def validate_expiry_date(expires_str, today_str: str = None) -> tuple:
    """Validate YYYY-MM-DD expiry date against today_str (Asia/Taipei by default)."""
    s = str(expires_str or "").strip()
    if not s:
        return ("valid", "")
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
        return ("invalid_date", "到期日格式錯誤")
    try:
        datetime.strptime(s, "%Y-%m-%d")
    except ValueError:
        return ("invalid_date", "到期日格式錯誤")
    ref_today = (today_str or "").strip() or today_tpe()
    if s < ref_today:
        return ("expired", "例外已到期")
    return ("valid", "")


def _exc_pkg_matches(epkg: str, cand_pkg: str, cand_key: str = "") -> bool:
    epkg_low = (epkg or "").strip().lower()
    epkg_norm = epkg_low.replace("_", "-")
    cand_low = (cand_pkg or "").strip().lower()
    cand_norm = cand_low.replace("_", "-")
    ckey_low = (cand_key or cand_low).strip().lower()
    return (
        epkg_low == cand_low
        or epkg_norm == cand_norm
        or epkg_low == ckey_low
        or epkg_norm == ckey_low.replace("_", "-")
    )


def evaluate_exception(
    exc_list: list,
    target: str,
    cve_id: str,
    pkg: str,
    pkg_key: str = "",
    today_str: str = None,
    source_package: str = "",
    affected_packages=None,
) -> dict:
    """Evaluate matching exception rules with expiry, status (in_triage), and package coverage."""
    ref_today = (today_str or "").strip() or today_tpe()
    norm_cve = norm_id(cve_id or "")
    aff_list = [str(p).strip() for p in (affected_packages or []) if str(p).strip()]
    src_pkg = (source_package or "").strip()

    expired_rules = []
    invalid_date_rules = []
    triage_rules = []
    partial_rules = []
    covered_pkgs = set()

    for e in (exc_list or []):
        if not isinstance(e, dict):
            continue
        ecve = norm_id(str(e.get("id") or e.get("cve") or ""))
        if not ecve or ecve != norm_cve:
            continue
        etgt = str(e.get("target") or "*").strip() or "*"
        if etgt != "*" and etgt != target:
            continue

        epkg = str(e.get("package") or "*").strip() or "*"
        full_match = False
        hits = []
        if epkg == "*":
            full_match = True
        elif src_pkg and _exc_pkg_matches(epkg, src_pkg):
            full_match = True
        elif aff_list:
            hits = [p for p in aff_list if _exc_pkg_matches(epkg, p)]
            if not hits:
                continue
            if len(aff_list) <= 1:
                full_match = True
        else:
            if not _exc_pkg_matches(epkg, pkg, pkg_key):
                continue
            full_match = True

        exp_state, _ = validate_expiry_date(e.get("expires"), ref_today)
        if exp_state == "invalid_date":
            invalid_date_rules.append(e)
            continue
        if exp_state == "expired":
            expired_rules.append(e)
            continue

        exc_status = str(e.get("status") or "risk_accepted").strip().lower()
        if exc_status == "in_triage":
            triage_rules.append(e)
            continue

        if full_match:
            return {
                "excepted": True,
                "rule": e,
                "expired_exception": False,
                "invalid_exception_date": False,
                "in_triage": False,
                "partial_exception": "",
                "partial_exception_pkgs": [],
                "warnings": [],
            }
        partial_rules.append(e)
        covered_pkgs.update(hits)

    if aff_list and len(aff_list) > 1 and all(p in covered_pkgs for p in aff_list):
        return {
            "excepted": True,
            "rule": partial_rules[0] if partial_rules else None,
            "expired_exception": False,
            "invalid_exception_date": False,
            "in_triage": False,
            "partial_exception": "",
            "partial_exception_pkgs": [],
            "warnings": [],
        }

    partial_pkgs = sorted(covered_pkgs)
    partial_label = f"部分套用例外：{', '.join(partial_pkgs)}" if partial_pkgs else ""
    rep_rule = (
        triage_rules[0]
        if triage_rules
        else (
            partial_rules[0]
            if partial_rules
            else (
                expired_rules[0]
                if expired_rules
                else (invalid_date_rules[0] if invalid_date_rules else None)
            )
        )
    )
    warnings = []
    if invalid_date_rules:
        warnings.append(f"例外規則 {norm_cve} 到期日格式錯誤")
    return {
        "excepted": False,
        "rule": rep_rule,
        "expired_exception": bool(expired_rules),
        "invalid_exception_date": bool(invalid_date_rules),
        "in_triage": bool(triage_rules),
        "partial_exception": partial_label,
        "partial_exception_pkgs": partial_pkgs,
        "warnings": warnings,
    }


def is_exception_match(
    exc_list: list,
    target: str,
    cve_id: str,
    pkg: str,
    pkg_key: str = "",
    today_str: str = None,
    source_package: str = "",
    affected_packages=None,
):
    res = evaluate_exception(
        exc_list,
        target,
        cve_id,
        pkg,
        pkg_key=pkg_key,
        today_str=today_str,
        source_package=source_package,
        affected_packages=affected_packages,
    )
    return res["rule"] if res["excepted"] else None


def _load_host_info(rt_path: str, fallback_name: str, target_src: str = "") -> dict:
    candidates = []
    if rt_path:
        rt_dir = os.path.dirname(os.path.abspath(rt_path))
        candidates.extend([
            os.path.join(rt_dir, f"{fallback_name}-host_info.json"),
            os.path.join(rt_dir, "host_info.json"),
            os.path.join(rt_dir, "meta", "host_info.json"),
        ])
    if target_src:
        candidates.extend([
            os.path.join(target_src, "meta", "host_info.json"),
            os.path.join(target_src, "host_info.json"),
        ])
    for cp in candidates:
        loaded = load_json_safe(cp)
        if isinstance(loaded, dict):
            return loaded
    return {}


def parse_runtime(rt_path: str, fallback_name: str, kind: str, target_src: str = "") -> dict:
    data = load_json_safe(rt_path)
    if not isinstance(data, dict):
        data = {}
    host_info = _load_host_info(rt_path, fallback_name, target_src)
    uid = str(data.get("target_uid") or "").strip()
    if not uid:
        seed = f"{kind}:{fallback_name}"
        uid = "name-" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:12]
    raw_port = data.get("host_port")
    if raw_port in (None, ""):
        raw_port = host_info.get("port")
    host_port = None
    if raw_port not in (None, "") and not isinstance(raw_port, bool):
        try:
            host_port = int(raw_port)
        except (TypeError, ValueError):
            host_port = None
    return {
        "target_uid": uid,
        "image_id": str(data.get("image_id") or "").strip(),
        "container_id": str(data.get("container_id") or "").strip(),
        "os_pretty": data.get("os_pretty") or "未知",
        "os_id": str(data.get("os_id") or "").strip(),
        "os_version_id": str(data.get("os_version_id") or "").strip(),
        "kernel_running": data.get("kernel_running") or "N/A",
        "reboot_required": bool(data.get("reboot_required")),
        "reboot_pkgs": data.get("reboot_pkgs") or [],
        "livepatch": data.get("livepatch") or "未提供",
        "eol": bool(data.get("eol")),
        "eol_note": data.get("eol_note") or "",
        "modules": data.get("modules") or [],
        "host_owner": str(data.get("host_owner") or host_info.get("owner") or "").strip(),
        "host_addr": str(data.get("host_addr") or host_info.get("host") or "").strip(),
        "host_port": host_port,
        "host_user": str(data.get("host_user") or host_info.get("user") or "").strip(),
        "host_notes": str(data.get("host_notes") or host_info.get("notes") or "").strip(),
        # None = the collected data has no such field; {} = present but unusable
        "pro_status": None if data.get("pro_status") is None else pro_probe.sanitize(data["pro_status"]),
    }


def pro_view(pro, today: str) -> dict:
    """Turn sanitized pro_status into card text and a state used by recommendations."""
    if pro is None:
        return {"state": "unknown", "text": "未確認（採集資料沒有這項，請重新採集）", "missing": []}
    attached = pro.get("attached")
    if attached is None:
        return {"state": "unknown", "text": "未確認", "missing": []}
    if attached is False:
        return {"state": "off", "text": "未啟用", "missing": []}
    expires = pro.get("expires") or ""
    if expires and expires < (pro.get("collected_at") or today):
        return {"state": "expired", "text": f"已過期（{expires}）", "missing": []}
    services = (("esm-infra", pro.get("esm_infra")), ("esm-apps", pro.get("esm_apps")))
    missing = [n for n, v in services if v == "disabled"]
    if missing:
        return {"state": "partial", "text": f"已啟用，但 {'、'.join(missing)} 未開啟", "missing": missing}
    unsure = [n for n, v in services if v not in ("enabled", "n/a")]
    if unsure:
        return {"state": "unsure", "text": f"已啟用，但 {'、'.join(unsure)} 狀態未確認", "missing": unsure}
    # Far-future contract dates (e.g. 9999) are placeholders; do not show them
    until = f"（至 {expires}）" if expires and expires < "2100" else ""
    return {"state": "on", "text": f"已啟用{until}", "missing": []}


def pro_action_text(view, pkg: str, to_ver: str) -> str:
    tail = f"更新 {pkg} 至 {to_ver}"
    state = (view or {}).get("state")
    if state == "on":
        return f"已啟用 Ubuntu Pro，直接{tail}"
    if state == "partial":
        return f"開啟 {'、'.join(view['missing'])} 後{tail}"
    if state == "unsure":
        return f"確認 {'、'.join(view['missing'])} 已開啟後{tail}"
    if state == "expired":
        return f"續約 Ubuntu Pro 後{tail}"
    note = "（尚未確認是否已啟用）" if state == "unknown" else ""
    return f"啟用 Ubuntu Pro 後{tail}{note}"


def pro_summary_text(states: list) -> str:
    on = sum(1 for s in states if s in ("on", "partial", "unsure"))
    counts = (("已啟用", on), ("未啟用", states.count("off")),
              ("未確認", states.count("unknown")), ("已過期", states.count("expired")))
    parts = [f"{label} {n} 台" for label, n in counts if n]
    return "Ubuntu Pro：" + "、".join(parts) if parts else ""


def _parse_os_release_file(path: str) -> tuple:
    """Parse ID and VERSION_ID from an os-release file."""
    if not path or not os.path.isfile(path):
        return ("", "")
    os_id = ""
    ver_id = ""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                ln = line.strip()
                if not ln or ln.startswith("#") or "=" not in ln:
                    continue
                k, v = ln.split("=", 1)
                ku = k.strip().upper()
                val = v.strip().strip('"').strip("'")
                if ku == "ID":
                    os_id = val
                elif ku == "VERSION_ID":
                    ver_id = val
    except OSError:
        return ("", "")
    return (os_id, ver_id)


def detect_ubuntu_release(
    rt: dict,
    kind: str,
    target_src: str = "",
    sbom_path: str = "",
    trivy_path: str = "",
) -> dict:
    """Detect Ubuntu release strictly via: 1) etc/os-release -> 2) SBOM operating-system -> 3) Trivy Metadata.OS.
    Never uses container os_pretty."""
    is_container = _is_container_kind(kind)

    # 1. etc/os-release (directory target_src/etc/os-release or runtime-captured os_id/os_version_id)
    os_id = ""
    ver_id = ""
    if target_src and os.path.isdir(target_src):
        os_id, ver_id = _parse_os_release_file(os.path.join(target_src, "etc", "os-release"))
        if not os_id:
            os_id, ver_id = _parse_os_release_file(os.path.join(target_src, "usr", "lib", "os-release"))
    if not os_id and isinstance(rt, dict):
        os_id = str(rt.get("os_id") or "").strip()
        ver_id = str(rt.get("os_version_id") or "").strip()
    if os_id:
        if os_id.lower() == "ubuntu":
            return {
                "is_ubuntu": True,
                "release": ubuntu_status.normalize_ubuntu_release(ver_id),
                "source": "os-release",
            }
        return {"is_ubuntu": False, "release": "", "source": "os-release"}

    # 2. SBOM operating-system component
    sbom_doc = load_json_safe(sbom_path) if sbom_path else None
    if isinstance(sbom_doc, dict):
        os_comps = []
        meta_comp = ((sbom_doc.get("metadata") or {}).get("component"))
        if isinstance(meta_comp, dict) and meta_comp.get("type") == "operating-system":
            os_comps.append(meta_comp)
        for comp in sbom_doc.get("components") or []:
            if isinstance(comp, dict) and comp.get("type") == "operating-system":
                os_comps.append(comp)
        for comp in os_comps:
            cname = str(comp.get("name") or "").strip().lower()
            cver = str(comp.get("version") or "").strip()
            cpurl = str(comp.get("purl") or "").strip().lower()
            if "ubuntu" in cname or "ubuntu" in cpurl:
                return {
                    "is_ubuntu": True,
                    "release": ubuntu_status.normalize_ubuntu_release(cver),
                    "source": "sbom",
                }
            if cname:
                return {"is_ubuntu": False, "release": "", "source": "sbom"}

    # 3. Trivy Metadata.OS
    trivy_doc = load_json_safe(trivy_path) if trivy_path else None
    if isinstance(trivy_doc, dict):
        os_obj = (trivy_doc.get("Metadata") or {}).get("OS")
        if isinstance(os_obj, dict):
            family = str(os_obj.get("Family") or "").strip().lower()
            name = str(os_obj.get("Name") or "").strip()
            if family == "ubuntu":
                return {
                    "is_ubuntu": True,
                    "release": ubuntu_status.normalize_ubuntu_release(name),
                    "source": "trivy",
                }
            if family:
                return {"is_ubuntu": False, "release": "", "source": "trivy"}

    # 4. Non-container hosts only: fallback to os_pretty if none of 1-3 exist (NEVER for containers)
    if not is_container and isinstance(rt, dict):
        os_pretty = str(rt.get("os_pretty") or "").strip()
        if "ubuntu" in os_pretty.lower():
            return {
                "is_ubuntu": True,
                "release": ubuntu_status.normalize_ubuntu_release(os_pretty),
                "source": "os_pretty_fallback",
            }

    return {"is_ubuntu": False, "release": "", "source": "none"}


def extract_packages_from_sbom(sbom_path: str) -> dict:
    """Extract {pkg_name: version} map from Syft CycloneDX JSON for package diff."""
    d = load_json_safe(sbom_path)
    if not validate_engine_output("syft", d):
        return {}
    pkgs = {}
    for comp in d.get("components") or []:
        if not isinstance(comp, dict):
            continue
        ctype = comp.get("type") or ""
        if ctype in ("file", "operating-system"):
            continue
        name = str(comp.get("name") or "").strip()
        ver = str(comp.get("version") or "").strip()
        if not name or not ver:
            continue
        # Keep deterministic sorted version list if duplicate names appear
        if name in pkgs and pkgs[name] != ver:
            continue
        pkgs[name] = ver
    return pkgs


_PYTHON_ECOS = {
    "pypi", "python", "python-pkg", "pip", "pipenv", "poetry", "uv", "wheel", "conda",
}
_PEP503_RE = re.compile(r"[-_.]+")
_RPM_SRC_RE = re.compile(r"\.(?:no)?src\.rpm$", re.IGNORECASE)
_UPSTREAM_PAREN_RE = re.compile(r"^([^\s(]+)\s*\(([^)]+)\)$")
_UNAME_R_RE = re.compile(r"^(\d+\.\d+(?:\.\d+)?-\d+)(?:-([A-Za-z0-9][A-Za-z0-9_-]*))?$")
_KERNEL_PKG_RE = re.compile(
    r"^linux-(?:(?P<pfx_flavor>[a-z0-9.-]+?)-)??"
    r"(?P<component>image(?:-unsigned)?|modules(?:-extra|-ivsc|-ipu6|-iwlwifi|-usbio|-v4l2loopback)?|headers|tools|cloud-tools|buildinfo)"
    r"-(?P<ver>\d+\.\d+(?:\.\d+)?-\d+)"
    r"(?:-(?P<sfx_flavor>[a-z0-9-]+))?$"
)


def normalize_ecosystem(raw_eco: str, purl: str = "") -> str:
    """Normalize scanner/SBOM ecosystem into canonical group (deb, rpm, apk, pypi, npm, go, ...)."""
    p = (purl or "").strip().lower()
    if p.startswith("pkg:"):
        ptype = p[4:].split("/", 1)[0].split("?", 1)[0].split("@", 1)[0]
        if ptype == "deb":
            return "deb"
        if ptype == "rpm":
            return "rpm"
        if ptype == "apk":
            return "apk"
        if ptype == "pypi":
            return "pypi"
        if ptype == "npm":
            return "npm"
        if ptype in ("golang", "go"):
            return "go"

    raw_low = (raw_eco or "").strip().lower()
    if not raw_low:
        return "unknown"
    if raw_low in {"deb", "dpkg", "ubuntu", "debian"} or raw_low.startswith(("ubuntu", "debian")):
        return "deb"
    if (
        raw_low in {
            "rpm", "redhat", "rhel", "rocky", "rockylinux", "alma", "almalinux",
            "centos", "oracle", "amazon", "suse", "sles", "opensuse", "opensuse-leap",
            "opensuse-tumbleweed", "fedora", "mariner", "azure-linux",
        }
        or raw_low.startswith(("red hat", "redhat", "rocky", "almalinux", "centos", "oracle", "suse", "opensuse"))
    ):
        return "rpm"
    if raw_low in {"apk", "alpine"} or raw_low.startswith("alpine"):
        return "apk"
    if raw_low in _PYTHON_ECOS:
        return "pypi"
    if raw_low in {"npm", "yarn", "pnpm", "node-pkg", "node", "nodejs"}:
        return "npm"
    if raw_low in {"golang", "gomod", "go-module", "go"}:
        return "go"
    return raw_low


def normalize_pkg_key(pkg: str, eco: str = "") -> str:
    """Normalize package name for cross-engine deduplication (lowercase, PEP 503 for PyPI)."""
    k = (pkg or "").strip().lower()
    eco_group = normalize_ecosystem(eco)
    if eco_group == "pypi":
        k = _PEP503_RE.sub("-", k)
    return k


def parse_upstream_value(val: str) -> tuple:
    """Parse upstream string (name@ver, name (ver), name-ver-rel.src.rpm, or name) -> (name, version)."""
    s = (val or "").strip()
    if not s:
        return ("", "")
    m = _UPSTREAM_PAREN_RE.match(s)
    if m:
        return (m.group(1).strip(), m.group(2).strip())
    if _RPM_SRC_RE.search(s):
        stem = _RPM_SRC_RE.sub("", s)
        parts = stem.rsplit("-", 2)
        if len(parts) == 3:
            return (parts[0].strip(), f"{parts[1]}-{parts[2]}".strip())
        if len(parts) == 2:
            return (parts[0].strip(), parts[1].strip())
        return (stem.strip(), "")
    if "@" in s:
        name, ver = s.split("@", 1)
        return (name.strip(), ver.strip())
    return (s, "")


def parse_purl_upstream(purl: str) -> tuple:
    """Extract and URL-decode ?upstream=... from a PURL string without mangling literal '+'."""
    s = (purl or "").strip()
    if "?" not in s:
        return ("", "")
    query = s.split("?", 1)[1].split("#", 1)[0]
    for param in query.split("&"):
        if not param:
            continue
        if "=" in param:
            k, v = param.split("=", 1)
        else:
            k, v = param, ""
        if k.strip().lower() == "upstream":
            decoded = urllib.parse.unquote(v)
            return parse_upstream_value(decoded)
    return ("", "")


def parse_dpkg_status(status_path: str) -> dict:
    """Parse var/lib/dpkg/status into source lookup map and installed package list."""
    out = {"by_pkg": {}, "installed_pkgs": []}
    if not status_path or not os.path.isfile(status_path):
        return out
    try:
        with open(status_path, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()
    except OSError:
        return out

    for stanza in re.split(r"\r?\n\r?\n+", content):
        if not stanza.strip():
            continue
        pkg_name = ""
        pkg_ver = ""
        source_raw = ""
        status_val = ""
        for line in stanza.splitlines():
            if not line or line[0] in (" ", "\t"):
                continue
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            kl = k.strip().lower()
            v = v.strip()
            if kl == "package":
                pkg_name = v
            elif kl == "version":
                pkg_ver = v
            elif kl == "source":
                source_raw = v
            elif kl == "status":
                status_val = v.lower()
        if not pkg_name:
            continue
        if status_val and "installed" not in status_val.split():
            continue
        if source_raw:
            src_name, src_ver = parse_upstream_value(source_raw)
            if not src_name:
                src_name = pkg_name
            if not src_ver:
                src_ver = pkg_ver
        else:
            src_name = pkg_name
            src_ver = pkg_ver
        pkey = pkg_name.strip().lower()
        out["by_pkg"][pkey] = (src_name, src_ver, pkg_ver)
        out["installed_pkgs"].append((pkg_name, pkg_ver))
    return out


def parse_sbom_upstreams(sbom_path: str) -> dict:
    """Extract upstream source mapping and installed packages from Syft CycloneDX JSON."""
    out = {"by_exact": {}, "by_pkg": {}, "installed_pkgs": []}
    d = load_json_safe(sbom_path)
    if not validate_engine_output("syft", d):
        return out
    for comp in d.get("components") or []:
        if not isinstance(comp, dict):
            continue
        ctype = comp.get("type") or ""
        if ctype in ("file", "operating-system"):
            continue
        name = str(comp.get("name") or "").strip()
        ver = str(comp.get("version") or "").strip()
        purl = str(comp.get("purl") or "").strip()
        if not name:
            continue
        eco_group = normalize_ecosystem("", purl=purl)
        pkg_key = normalize_pkg_key(name, eco_group)
        out["installed_pkgs"].append((name, ver, eco_group))
        src_name, src_ver = parse_purl_upstream(purl)
        if src_name:
            final_ver = src_ver or ver
            out["by_exact"][(eco_group, pkg_key, ver)] = (src_name, final_ver)
            if (eco_group, pkg_key) not in out["by_pkg"]:
                out["by_pkg"][(eco_group, pkg_key)] = (src_name, final_ver)
    return out


_DOTTED_META_VER_RE = re.compile(r"^\d+\.\d+\.\d+\.\d+(?:\.\d+)?$")
_META_KERNEL_PKG_RE = re.compile(
    r"^linux-(?:(?:image|headers|modules|tools|cloud-tools|signed-image)-)?"
    r"(?:generic|virtual|lowlatency|kvm|aws|azure|gcp|gke|oracle|ibm|raspi|oem)"
    r"(?:-(?:hwe|lts|edge|\d+(?:\.\d+)*))*$"
)
_NON_META_LINUX_PKGS = {
    "linux-libc-dev",
    "linux-firmware",
    "linux-base",
    "linux-tools-common",
    "linux-cloud-tools-common",
    "linux-doc",
}


def is_meta_kernel_pkg(raw_source_pkg: str, pkg_name: str = "", ver: str = "") -> bool:
    """Return True if package originates from linux-meta / linux-meta-* or unversioned kernel meta-package."""
    s = (raw_source_pkg or "").strip().lower()
    p = (pkg_name or "").strip().lower()
    if (
        s == "linux-meta"
        or s.startswith("linux-meta-")
        or p == "linux-meta"
        or p.startswith("linux-meta-")
    ):
        return True
    if not p or p in _NON_META_LINUX_PKGS or not p.startswith("linux-"):
        return False
    if parse_kernel_pkg_name(p) is not None:
        return False
    if _META_KERNEL_PKG_RE.match(p):
        v = (ver or "").strip()
        if not v or _DOTTED_META_VER_RE.fullmatch(v):
            return True
    return False


def _extract_meta_kernel_flavor(pkg_name: str, raw_src_pkg: str = "") -> str:
    """Extract Ubuntu kernel flavor (e.g. 'kvm', 'generic', 'aws') from a kernel meta-package or source."""
    for candidate in ((raw_src_pkg or "").strip().lower(), (pkg_name or "").strip().lower()):
        if not candidate:
            continue
        if candidate == "linux-meta" or candidate == "linux":
            return "generic"
        if candidate.startswith("linux-meta-"):
            rest = candidate[len("linux-meta-"):]
        elif candidate.startswith("linux-"):
            rest = candidate[len("linux-"):]
        else:
            continue
        rest = re.sub(
            r"^(?:signed-)?(?:image-unsigned|image|headers|modules-extra|modules|tools|cloud-tools)-",
            "",
            rest,
        )
        rest = re.sub(r"-(?:hwe|lts|edge)(?:-\d+(?:\.\d+)*)?$", "", rest)
        rest = re.sub(r"-\d+(?:\.\d+)*$", "", rest)
        if rest in ("", "hwe", "virtual"):
            return "generic"
        return rest
    return ""


def build_source_context(
    kind: str,
    run_info,
    dpkg_info: dict = None,
    sbom_info: dict = None,
) -> dict:
    """Build per-target source context including running kernel -> installed version mapping."""
    dpkg_d = dpkg_info if isinstance(dpkg_info, dict) else {"by_pkg": {}, "installed_pkgs": []}
    sbom_d = sbom_info if isinstance(sbom_info, dict) else {"by_exact": {}, "by_pkg": {}, "installed_pkgs": []}
    by_source = {}
    by_flavor = {}

    if not _is_container_kind(kind) and run_info is not None:
        dpkg_by_pkg = dpkg_d.get("by_pkg") or {}
        sbom_by_exact = sbom_d.get("by_exact") or {}
        sbom_by_pkg = sbom_d.get("by_pkg") or {}
        candidates = []

        for pname, pver in dpkg_d.get("installed_pkgs") or ():
            pname_s = str(pname or "").strip()
            pver_s = str(pver or "").strip()
            hit = dpkg_by_pkg.get(pname_s.lower())
            src_name = str(hit[0] or "").strip() if hit else ""
            src_ver = str(hit[1] or "").strip() if hit else pver_s
            candidates.append((0, pname_s, pver_s, src_name, src_ver))

        for pname, pver, eco_g in sbom_d.get("installed_pkgs") or ():
            if eco_g and eco_g != "deb":
                continue
            pname_s = str(pname or "").strip()
            pver_s = str(pver or "").strip()
            pkey = normalize_pkg_key(pname_s, "deb")
            shit = sbom_by_exact.get(("deb", pkey, pver_s)) or sbom_by_pkg.get(("deb", pkey))
            src_name = str(shit[0] or "").strip() if shit else ""
            src_ver = str(shit[1] or "").strip() if shit else pver_s
            candidates.append((1, pname_s, pver_s, src_name, src_ver))

        best_by_source = {}
        best_by_flavor = {}
        run_ver = run_info.get("ver") or ""
        run_flavor = run_info.get("flavor") or ""

        for origin_prio, pname, pver, raw_src, raw_src_ver in candidates:
            if not pname or is_meta_kernel_pkg(raw_src, pname, pver):
                continue
            kinfo = parse_kernel_pkg_name(pname)
            if kinfo is None:
                continue
            if kinfo["ver"] != run_ver:
                continue
            kflavor = kinfo["flavor"]
            if kflavor and run_flavor and kflavor != run_flavor:
                continue

            eff_ver = (raw_src_ver or pver or "").strip()
            if not eff_ver or _DOTTED_META_VER_RE.fullmatch(eff_ver):
                continue

            eff_flavor = kflavor or run_flavor or "generic"
            if raw_src:
                eff_src = normalize_source_pkg_name(raw_src, "deb")
            else:
                eff_src = "linux" if eff_flavor in ("", "generic") else f"linux-{eff_flavor}"
            if not eff_src:
                continue

            comp = kinfo["component"] or ""
            comp_prio = 0 if kinfo["is_image"] else (1 if comp.startswith("modules") else (2 if comp.startswith("headers") else 3))
            flavor_exact_prio = 0 if kflavor else 1
            rank = (comp_prio, flavor_exact_prio, origin_prio, pname.lower())
            entry = {
                "source_package": eff_src,
                "version": eff_ver,
                "flavor": eff_flavor,
                "package": pname,
            }

            prev_s = best_by_source.get(eff_src)
            if prev_s is None or rank < prev_s[0]:
                best_by_source[eff_src] = (rank, entry)

            if kflavor:
                prev_f = best_by_flavor.get(kflavor)
                if prev_f is None or rank < prev_f[0]:
                    best_by_flavor[kflavor] = (rank, entry)
            elif run_flavor in ("", "generic") and (eff_src == "linux" or eff_src.startswith("linux-hwe-")):
                prev_f = best_by_flavor.get("generic")
                if prev_f is None or rank < prev_f[0]:
                    best_by_flavor["generic"] = (rank, entry)

        by_source = {k: v[1] for k, v in best_by_source.items()}
        by_flavor = {k: v[1] for k, v in best_by_flavor.items()}

    return {
        "kind": kind,
        "run_info": run_info,
        "dpkg_info": dpkg_d,
        "sbom_info": sbom_d,
        "kernel_installed_map": {
            "by_source": by_source,
            "by_flavor": by_flavor,
        },
    }


def resolve_meta_kernel_target(pkg_name: str, raw_src_pkg: str = "", source_ctx: dict = None):
    """Map a kernel meta-package to the installed running kernel's source package and version."""
    kmap = (source_ctx or {}).get("kernel_installed_map") or {}
    by_source = kmap.get("by_source") or {}
    by_flavor = kmap.get("by_flavor") or {}
    if not by_source and not by_flavor:
        return None
    norm_src = normalize_source_pkg_name(raw_src_pkg, "deb")
    if norm_src and norm_src in by_source:
        return by_source[norm_src]
    flavor = _extract_meta_kernel_flavor(pkg_name, raw_src_pkg)
    if flavor and flavor in by_flavor:
        return by_flavor[flavor]
    return None


def normalize_source_pkg_name(raw_source_pkg: str, eco_group: str = "") -> str:
    """Normalize source package name: PEP 503 for PyPI; merge linux-signed*/linux-meta* to linux*."""
    s = (raw_source_pkg or "").strip().lower()
    if not s:
        return ""
    if eco_group == "pypi":
        return _PEP503_RE.sub("-", s)
    if s == "linux-signed" or s == "linux-meta":
        return "linux"
    if s.startswith("linux-signed-"):
        return "linux-" + s[len("linux-signed-"):]
    if s.startswith("linux-meta-"):
        return "linux-" + s[len("linux-meta-"):]
    return s


def parse_uname_r(uname_r: str):
    """Parse uname -r (e.g. '6.8.0-163-generic') -> {'ver': '6.8.0-163', 'flavor': 'generic'} or None."""
    s = (uname_r or "").strip()
    if not s or s.upper() == "N/A" or s in ("未知", "unknown"):
        return None
    m = _UNAME_R_RE.match(s)
    if not m:
        return None
    return {
        "ver": m.group(1),
        "flavor": (m.group(2) or "").lower(),
    }


def _is_container_kind(kind: str) -> bool:
    """Return True if target kind represents a container image rather than a live/collected host."""
    k = (kind or "").strip().lower()
    return k in ("container-tar", "image", "docker-archive", "oci-archive", "container", "oci") or k.startswith(("container", "docker", "oci"))


def _has_uname_r(uname_r: str) -> bool:
    """Return True if uname -r string is present and not N/A or unknown."""
    s = (uname_r or "").strip()
    return bool(s) and s.upper() != "N/A" and s.lower() not in ("未知", "unknown")


def parse_kernel_pkg_name(pkg_name: str):
    """Parse versioned Ubuntu/Debian kernel package name -> {'ver', 'flavor', 'component', 'is_image'} or None."""
    s = (pkg_name or "").strip().lower()
    if not s.startswith("linux-"):
        return None
    m = _KERNEL_PKG_RE.match(s)
    if not m:
        return None
    comp = m.group("component")
    sfx = (m.group("sfx_flavor") or "").strip()
    if sfx.endswith("-dbgsym"):
        sfx = sfx[:-len("-dbgsym")]
    pfx = (m.group("pfx_flavor") or "").strip()
    if pfx:
        if pfx == "hwe" or pfx.startswith("hwe-"):
            pfx = ""
        else:
            pfx = re.sub(r"(?:-hwe)?-\d+(?:\.\d+)*$", "", pfx)
    flavor = sfx or pfx
    is_image = comp in ("image", "image-unsigned") and not s.endswith("-dbgsym")
    return {
        "ver": m.group("ver"),
        "flavor": flavor,
        "component": comp,
        "is_image": is_image,
    }


def classify_kernel_package(pkg_name: str, eco_group: str, source_ctx: dict = None) -> str:
    """Classify package as 'normal', 'running', 'other_kernel', or 'container_kernel'."""
    ctx = source_ctx or {}
    if eco_group and eco_group != "deb":
        return "normal"
    kinfo = parse_kernel_pkg_name(pkg_name)
    if kinfo is None:
        return "normal"
    if _is_container_kind(ctx.get("kind")):
        return "container_kernel"
    run_info = ctx.get("run_info")
    if run_info is None:
        # uname -r unavailable (N/A): include all kernel packages as running
        return "running"
    if kinfo["ver"] != run_info["ver"]:
        return "other_kernel"
    if kinfo["flavor"] and run_info["flavor"] and kinfo["flavor"] != run_info["flavor"]:
        return "other_kernel"
    return "running"


def resolve_source_package(
    eco_group: str,
    pkg: str,
    pkg_key: str,
    ver: str,
    *,
    purl: str = "",
    engine_src_pkg: str = "",
    engine_src_ver: str = "",
    source_ctx: dict = None,
) -> tuple:
    """Resolve (raw_source_pkg, source_ver, source_inferred) per P0-3 priority order."""
    ctx = source_ctx or {}
    # 1. deb only: var/lib/dpkg/status Source: field
    if eco_group == "deb":
        dpkg_by_pkg = (ctx.get("dpkg_info") or {}).get("by_pkg") or {}
        hit = dpkg_by_pkg.get(pkg_key)
        if hit:
            return (hit[0], hit[1] or ver, False)

    # 2. SBOM purl ?upstream=... -> Grype artifact.upstreams -> Trivy SrcName / PURL upstream=
    sbom_info = ctx.get("sbom_info") or {}
    by_exact = sbom_info.get("by_exact") or {}
    by_pkg = sbom_info.get("by_pkg") or {}
    shit = by_exact.get((eco_group, pkg_key, ver)) or by_pkg.get((eco_group, pkg_key))
    if shit and shit[0]:
        return (shit[0], shit[1] or ver, False)

    if engine_src_pkg:
        es_name, es_ver = parse_upstream_value(engine_src_pkg) if _RPM_SRC_RE.search(engine_src_pkg) else (engine_src_pkg.strip(), "")
        if es_name:
            return (es_name, engine_src_ver or es_ver or ver, False)

    if purl:
        pu_name, pu_ver = parse_purl_upstream(purl)
        if pu_name:
            return (pu_name, pu_ver or ver, False)

    # 3. Fallback: package name itself
    return ((pkg or "").strip(), ver, True)


def detect_installed_kernel_states(
    kind: str,
    run_info,
    dpkg_info: dict,
    sbom_info: dict,
    raw_findings: dict,
    target_name: str,
) -> tuple:
    """Return (newer_kernel_pkgs, other_kernel_pkgs) for hosts and ([], versioned_kernel_pkgs) for containers."""
    is_container = _is_container_kind(kind)
    if not is_container and run_info is None:
        return ([], [])
    seen_pkgs = set()
    for pname, _pver in (dpkg_info or {}).get("installed_pkgs") or ():
        if pname:
            seen_pkgs.add(pname.strip())
    for pname, _pver, eco_g in (sbom_info or {}).get("installed_pkgs") or ():
        if pname and (not eco_g or eco_g == "deb"):
            seen_pkgs.add(pname.strip())
    for rec in (raw_findings or {}).values():
        if rec.get("target") == target_name and rec.get("eco_group") == "deb" and rec.get("package"):
            seen_pkgs.add(rec["package"].strip())

    if is_container:
        container_kpkgs = [
            pname for pname in sorted(seen_pkgs, key=str.lower)
            if parse_kernel_pkg_name(pname) is not None
        ]
        return ([], container_kpkgs)

    newer_pkgs = []
    other_pkgs = []
    r_ver = run_info["ver"]
    r_flavor = run_info["flavor"]
    for pname in sorted(seen_pkgs, key=str.lower):
        kinfo = parse_kernel_pkg_name(pname)
        if kinfo is None:
            continue
        k_ver = kinfo["ver"]
        k_flavor = kinfo["flavor"]
        flavor_compatible = (not k_flavor) or (not r_flavor) or (k_flavor == r_flavor)
        if k_ver == r_ver and flavor_compatible:
            continue
        other_pkgs.append(pname)
        if kinfo["is_image"] and flavor_compatible and ver_cmp(k_ver, r_ver) > 0:
            newer_pkgs.append(pname)
    return (newer_pkgs, other_pkgs)


def _is_temp_sbom_path(path: str) -> bool:
    """Return True if path points to a temporary scanner-generated SBOM under raw/."""
    norm = (path or "").strip().replace("\\", "/")
    if not norm:
        return True
    low = norm.lower()
    return ("/raw/" in low or low.startswith("raw/")) and low.endswith(".cdx.json")


_ENGINE_SEVERITY_ORDER = ("grype", "trivy", "osv")


def _merge_engine_severities(base: dict, incoming: dict) -> dict:
    """Merge per-engine severity ratings without cross-engine max()."""
    out = dict(base) if isinstance(base, dict) else {}
    if not isinstance(incoming, dict):
        return out
    for ek, raw_v in incoming.items():
        if not ek:
            continue
        if ek == "osv_ubuntu":
            ev = ubuntu_status.normalize_ubuntu_priority(raw_v)
            if not ev:
                continue
            prev_ev = ubuntu_status.normalize_ubuntu_priority(out.get(ek) or "")
            if not prev_ev or SEV_ORDER.get(ev, 0) > SEV_ORDER.get(prev_ev, 0):
                out[ek] = ev
        else:
            ev = norm_sev(raw_v or "")
            prev_ev = norm_sev(out.get(ek) or "") if ek in out else ""
            if not prev_ev or prev_ev == "UNKNOWN":
                out[ek] = ev
            elif ev != "UNKNOWN" and SEV_ORDER.get(ev, 0) > SEV_ORDER.get(prev_ev, 0):
                out[ek] = ev
    return out


def _pick_engine_severity(eng_sevs: dict) -> tuple:
    """Pick severity using fixed engine precedence: Grype > Trivy > OSV."""
    if isinstance(eng_sevs, dict):
        for eng in _ENGINE_SEVERITY_ORDER:
            sv = norm_sev(eng_sevs.get(eng) or "")
            if sv != "UNKNOWN":
                return (sv, eng)
    return ("UNKNOWN", "unknown")


def resolve_unified_severity(rec: dict, ubuntu_info=None, ubuntu_db=None) -> tuple:
    """Resolve unified (severity, severity_source) for a finding record.
    - Ubuntu deb packages (is_ubuntu and eco_group == 'deb'):
      1. Local Canonical SQLite ubuntu_priority -> (sev, 'canonical')
      2. engine_severities['osv_ubuntu'] -> (sev, 'canonical')
      3. Engine precedence Grype > Trivy > OSV -> (sev, engine)
      4. ('UNKNOWN', 'unknown')
    - Non-Ubuntu packages (RPM, APK, PyPI, npm, etc.):
      1. Engine precedence Grype > Trivy > OSV -> (sev, engine)
      2. ('UNKNOWN', 'unknown')
    """
    rec = rec if isinstance(rec, dict) else {}
    uinfo = ubuntu_info if isinstance(ubuntu_info, dict) else {}
    is_ubuntu = bool(uinfo.get("is_ubuntu"))
    ubuntu_release = str(uinfo.get("release") or "").strip()
    eco_group = str(rec.get("eco_group") or "unknown").strip().lower()
    eng_sevs = rec.get("engine_severities") if isinstance(rec.get("engine_severities"), dict) else {}

    if is_ubuntu and eco_group == "deb":
        if ubuntu_db is not None and not getattr(ubuntu_db, "corrupted", False) and ubuntu_db.is_available():
            src_pkg = str(rec.get("source_package") or "").strip().lower()
            cid = str(rec.get("id") or "").strip()
            try:
                raw_prio = ubuntu_db.lookup_ubuntu_priority(ubuntu_release, src_pkg, cid)
            except sqlite3.DatabaseError:
                raw_prio = ""
            prio = ubuntu_status.normalize_ubuntu_priority(raw_prio)
            if prio:
                return (prio, "canonical")

        osv_u = ubuntu_status.normalize_ubuntu_priority(eng_sevs.get("osv_ubuntu") or "")
        if osv_u:
            return (osv_u, "canonical")

    return _pick_engine_severity(eng_sevs)


def _merge_finding_record(findings: dict, key: tuple, src: dict):
    """Merge a normalized finding record dict into findings."""
    rec = findings.get(key)
    pkg_clean = src["package"]
    ver = src["version"]
    fv = src["fixed_version"]
    is_fixed = bool(src["fixed"])
    sev = src["severity"]
    epss = src["epss"]
    risk = src["risk"]
    title = src["title"]
    is_meta = bool(src.get("is_meta"))
    eco_g = src.get("eco_group") or normalize_ecosystem(next(iter(src.get("ecos") or ()), ""))
    use_dpkg = (eco_g == "deb")
    src_cands = []
    for raw_c in (src.get("fixed_candidates") or ()):
        c = str(raw_c or "").strip()
        if not c or _is_commit_hash(c):
            continue
        if (is_meta or is_valid_fixed(c, ver, use_dpkg=use_dpkg)) and c not in src_cands:
            src_cands.append(c)
    if fv and (is_meta or is_valid_fixed(fv, ver, use_dpkg=use_dpkg)) and fv not in src_cands:
        src_cands.append(fv)

    src_eng_sevs = _merge_engine_severities({}, src.get("engine_severities"))
    if not src_eng_sevs and len(src.get("engines") or ()) == 1:
        only_eng = next(iter(src["engines"]))
        if only_eng:
            src_eng_sevs[only_eng] = norm_sev(sev)

    src_has_non_rej = bool(src.get("has_non_rejected", not bool(src.get("osv_rejected"))))
    src_osv_rej = bool(src.get("osv_rejected"))

    if rec is None:
        init_fv, _ = select_nearest_fixed(src_cands, ver, use_dpkg=use_dpkg, is_meta=is_meta)
        init_sev, _ = _pick_engine_severity(src_eng_sevs)
        if init_sev == "UNKNOWN" and norm_sev(sev) != "UNKNOWN" and not src_eng_sevs:
            init_sev = norm_sev(sev)
        rec = {
            "target": src["target"],
            "id": src["id"],
            "package": pkg_clean,
            "pkg_key": src["pkg_key"],
            "eco_group": eco_g,
            "source_package": src.get("source_package") or src["pkg_key"],
            "source_version": src.get("source_version") or ver,
            "source_inferred": bool(src.get("source_inferred", True)),
            "is_meta": is_meta,
            "resolved_kernel_source": src.get("resolved_kernel_source") or "",
            "resolved_kernel_version": src.get("resolved_kernel_version") or "",
            "kernel_state": src.get("kernel_state") or "normal",
            "version": ver,
            "fixed_candidates": src_cands,
            "fixed_version": init_fv if is_fixed else "",
            "fixed": is_fixed,
            "kev": bool(src.get("kev")),
            "osv_rejected": src_osv_rej,
            "has_non_rejected": src_has_non_rej,
            "is_rejected": src_osv_rej and (not src_has_non_rej),
            "severity": init_sev,
            "engine_severities": src_eng_sevs,
            "epss": epss,
            "risk": risk,
            "ecos": set(),
            "engines": set(),
            "engine_fix_details": {},
            "is_ubuntu_pkg": bool(src.get("is_ubuntu_pkg")),
            "title": title,
            "source_paths": [],
        }
        findings[key] = rec
    else:
        if src.get("is_ubuntu_pkg"):
            rec["is_ubuntu_pkg"] = True
        if src.get("kev"):
            rec["kev"] = True
        rec["has_non_rejected"] = bool(rec.get("has_non_rejected", not bool(rec.get("osv_rejected")))) or src_has_non_rej
        rec["osv_rejected"] = bool(rec.get("osv_rejected")) or src_osv_rej
        rec["is_rejected"] = bool(rec["osv_rejected"]) and (not bool(rec["has_non_rejected"]))
        if pkg_clean and pkg_clean == pkg_clean.lower() and rec["package"] != rec["package"].lower():
            rec["package"] = pkg_clean
        if not rec["title"] and title:
            rec["title"] = title
        rec["engine_severities"] = _merge_engine_severities(rec.get("engine_severities"), src_eng_sevs)
        picked_sev, _ = _pick_engine_severity(rec["engine_severities"])
        if picked_sev != "UNKNOWN":
            rec["severity"] = picked_sev
        rec["epss"] = max(rec["epss"], epss)
        rec["risk"] = max(rec["risk"], risk)
        if not src.get("source_inferred", True) and rec.get("source_inferred", True):
            rec["source_package"] = src.get("source_package") or rec["source_package"]
            if src.get("source_version"):
                rec["source_version"] = src["source_version"]
            rec["source_inferred"] = False
        if not rec.get("resolved_kernel_version") and src.get("resolved_kernel_version"):
            rec["resolved_kernel_version"] = src["resolved_kernel_version"]
        if not rec.get("resolved_kernel_source") and src.get("resolved_kernel_source"):
            rec["resolved_kernel_source"] = src["resolved_kernel_source"]
        if not is_meta:
            rec["is_meta"] = False
        existing_cands = list(rec.get("fixed_candidates") or [])
        for c in src_cands:
            if c not in existing_cands:
                existing_cands.append(c)
        if not rec["is_meta"]:
            existing_cands = [c for c in existing_cands if is_valid_fixed(c, ver, use_dpkg=use_dpkg)]
        rec["fixed_candidates"] = existing_cands
        if is_fixed:
            rec["fixed"] = True
        if rec["fixed"]:
            chosen_fv, _ = select_nearest_fixed(existing_cands, ver, use_dpkg=use_dpkg, is_meta=rec["is_meta"])
            rec["fixed_version"] = chosen_fv
        if not rec["is_meta"] and rec["fixed_version"] and not is_valid_fixed(rec["fixed_version"], ver, use_dpkg=use_dpkg):
            rec["fixed_version"] = ""
            rec["fixed"] = False

    rec["engines"].update(src.get("engines") or ())
    rec["ecos"].update(src.get("ecos") or ())
    for eng_k, det_v in (src.get("engine_fix_details") or {}).items():
        if eng_k not in rec["engine_fix_details"]:
            det_copy = dict(det_v)
            if "fixed_candidates" not in det_copy:
                det_copy["fixed_candidates"] = [det_copy["fixed_version"]] if det_copy.get("fixed_version") else []
            rec["engine_fix_details"][eng_k] = det_copy
        else:
            prev_det = rec["engine_fix_details"][eng_k]
            prev_cands = list(prev_det.get("fixed_candidates") or [])
            for dc in (det_v.get("fixed_candidates") or ([det_v.get("fixed_version")] if det_v.get("fixed_version") else [])):
                if dc and dc not in prev_cands:
                    prev_cands.append(dc)
            prev_det["fixed_candidates"] = prev_cands
            if prev_cands:
                prev_det["fixed_version"], _ = select_nearest_fixed(prev_cands, ver, use_dpkg=use_dpkg, is_meta=rec["is_meta"])
            if det_v.get("state") == "fixed":
                prev_det["state"] = "fixed"
    for sp in src.get("source_paths") or ():
        if sp and not _is_temp_sbom_path(sp) and sp not in rec["source_paths"]:
            rec["source_paths"].append(sp)


def _merge_staged_findings(findings: dict, local_findings: dict):
    """Commit all staged findings from a single engine run into the global findings dict."""
    for key, rec in local_findings.items():
        _merge_finding_record(findings, key, rec)


def _merge_finding(
    findings: dict,
    *,
    target: str,
    cid: str,
    pkg: str,
    ver: str,
    fixed_ver: str,
    is_fixed: bool,
    sev: str,
    eco: str,
    engine: str,
    title: str,
    source_path: str = "",
    epss: float = 0.0,
    risk: float = 0.0,
    purl: str = "",
    src_pkg: str = "",
    src_ver: str = "",
    fix_state: str = "",
    fixed_candidates: list = None,
    kev: bool = False,
    source_ctx: dict = None,
    extra_engine_severities: dict = None,
    osv_rejected: bool = False,
):
    """Merge a scanner finding into staged findings keyed by (target, cid, eco_group, source_package, kernel_state, pkg_key, ver)."""
    eco_group = normalize_ecosystem(eco, purl=purl)
    use_dpkg = (eco_group == "deb")
    pkg_clean = (pkg or "").strip()
    pkg_key = normalize_pkg_key(pkg_clean, eco_group)
    raw_src_pkg, resolved_src_ver, src_inferred = resolve_source_package(
        eco_group,
        pkg_clean,
        pkg_key,
        ver,
        purl=purl,
        engine_src_pkg=src_pkg,
        engine_src_ver=src_ver,
        source_ctx=source_ctx,
    )
    is_meta = (eco_group == "deb" or not eco_group) and is_meta_kernel_pkg(raw_src_pkg, pkg_clean, ver)
    source_package = normalize_source_pkg_name(raw_src_pkg, eco_group) or pkg_key
    resolved_kernel_source = ""
    resolved_kernel_version = ""
    if is_meta:
        meta_hit = resolve_meta_kernel_target(pkg_clean, raw_src_pkg, source_ctx)
        if meta_hit:
            resolved_kernel_source = meta_hit.get("source_package") or ""
            resolved_kernel_version = meta_hit.get("version") or ""
            if resolved_kernel_source:
                source_package = resolved_kernel_source
                src_inferred = False
    kernel_state = classify_kernel_package(pkg_clean, eco_group, source_ctx)

    cands = []
    seen_c = set()
    for raw_c in (fixed_candidates if fixed_candidates is not None else ([fixed_ver] if fixed_ver else [])):
        c = str(raw_c or "").strip()
        if not c or _is_commit_hash(c):
            continue
        if (is_meta or is_valid_fixed(c, ver, use_dpkg=use_dpkg)) and c not in seen_c:
            seen_c.add(c)
            cands.append(c)

    fv, _ = select_nearest_fixed(cands, ver, use_dpkg=use_dpkg, is_meta=is_meta)
    if not cands and is_fixed and fixed_ver:
        fv_raw = _clean_fixed_display(fixed_ver, ver)
        if is_meta and fv_raw and not _is_commit_hash(fv_raw):
            fv = fv_raw
            cands = [fv_raw]
        elif fv_raw and is_valid_fixed(fv_raw, ver, use_dpkg=use_dpkg):
            fv = fv_raw
            cands = [fv_raw]
    if is_meta:
        if not fv or _is_commit_hash(fv):
            fv = ""
            is_fixed = False
    else:
        if fv and not is_valid_fixed(fv, ver, use_dpkg=use_dpkg):
            fv = ""
            is_fixed = False
        elif not fv and not is_fixed:
            is_fixed = False

    key = (target, cid, eco_group, source_package, kernel_state, pkg_key, ver)
    sp = (source_path or "").strip()
    eng_fix_details = {}
    if engine:
        eff_state = (fix_state or "").strip().lower() or ("fixed" if is_fixed else "unknown")
        eng_fix_details[engine] = {
            "state": eff_state,
            "fixed_version": fv,
            "fixed_candidates": list(cands),
        }
    eng_sevs = {}
    if engine:
        eng_sevs[engine] = norm_sev(sev)
    if isinstance(extra_engine_severities, dict):
        for ek, ev in extra_engine_severities.items():
            if ek and ev:
                eng_sevs[ek] = ev
    src = {
        "target": target,
        "id": cid,
        "package": pkg_clean,
        "pkg_key": pkg_key,
        "eco_group": eco_group,
        "source_package": source_package,
        "source_version": resolved_src_ver or ver,
        "source_inferred": src_inferred,
        "is_meta": is_meta,
        "resolved_kernel_source": resolved_kernel_source,
        "resolved_kernel_version": resolved_kernel_version,
        "kernel_state": kernel_state,
        "version": ver,
        "fixed_candidates": cands,
        "fixed_version": fv,
        "fixed": bool(is_fixed),
        "kev": bool(kev),
        "osv_rejected": bool(osv_rejected),
        "has_non_rejected": not bool(osv_rejected),
        "is_rejected": bool(osv_rejected),
        "severity": sev,
        "engine_severities": eng_sevs,
        "epss": epss,
        "risk": risk,
        "ecos": {eco} if eco else set(),
        "engines": {engine} if engine else set(),
        "engine_fix_details": eng_fix_details,
        "is_ubuntu_pkg": ("ubuntu" in (eco or "").lower()) or ("pkg:deb/ubuntu/" in (purl or "").lower()),
        "title": title,
        "source_paths": [sp] if (sp and not _is_temp_sbom_path(sp)) else [],
    }
    _merge_finding_record(findings, key, src)


def parse_trivy(path: str, target: str, findings: dict, engine_counts: dict, raw_totals: dict, source_ctx: dict = None):
    d = load_json_safe(path)
    if not validate_engine_output("trivy", d):
        return
    total = 0
    for res in d.get("Results") or []:
        if not isinstance(res, dict):
            continue
        res_target = str(res.get("Target") or "").strip()
        res_type = res.get("Type") or "os"
        vulns = res.get("Vulnerabilities") or []
        if not isinstance(vulns, list):
            continue
        for v in vulns:
            if not isinstance(v, dict):
                continue
            total += 1
            cid = norm_id(v.get("VulnerabilityID") or "")
            pkg = v.get("PkgName") or ""
            ver = v.get("InstalledVersion") or ""
            pkg_id = v.get("PkgIdentifier") if isinstance(v.get("PkgIdentifier"), dict) else {}
            purl = str(pkg_id.get("PURL") or v.get("PURL") or "").strip()
            src_name = str(v.get("SrcName") or "").strip()
            src_ver = str(v.get("SrcVersion") or "").strip()
            eco_g = normalize_ecosystem(res_type, purl=purl)
            use_dpkg = (eco_g == "deb")
            raw_src_guess, _, _ = resolve_source_package(
                eco_g, pkg, normalize_pkg_key(pkg, eco_g), ver,
                purl=purl, engine_src_pkg=src_name, engine_src_ver=src_ver, source_ctx=source_ctx,
            )
            is_meta = (eco_g == "deb" or not eco_g) and is_meta_kernel_pkg(raw_src_guess, pkg, ver)
            raw_fixed = str(v.get("FixedVersion") or "")
            fixed_candidates = []
            seen_fc = set()
            for cand in raw_fixed.split(","):
                c = cand.strip()
                if not c or _is_commit_hash(c):
                    continue
                if (is_meta or is_valid_fixed(c, ver, use_dpkg=use_dpkg)) and c not in seen_fc:
                    seen_fc.add(c)
                    fixed_candidates.append(c)
            fixed_ver, _ = select_nearest_fixed(fixed_candidates, ver, use_dpkg=use_dpkg, is_meta=is_meta)
            trivy_status = str(v.get("Status") or "").strip().lower()
            sev = norm_sev(v.get("Severity") or "")
            title = (v.get("Title") or v.get("Description") or "").strip()[:260]
            _merge_finding(
                findings,
                target=target,
                cid=cid,
                pkg=pkg,
                ver=ver,
                fixed_ver=fixed_ver,
                is_fixed=bool(fixed_ver),
                sev=sev,
                eco=res_type,
                engine="trivy",
                title=title,
                source_path=res_target,
                purl=purl,
                src_pkg=src_name,
                src_ver=src_ver,
                fix_state=("fixed" if fixed_ver else (trivy_status or "unknown")),
                fixed_candidates=fixed_candidates,
                source_ctx=source_ctx,
            )
    raw_totals[(target, "trivy")] = total
    engine_counts["trivy"] += total


def parse_grype(path: str, target: str, findings: dict, engine_counts: dict, raw_totals: dict, source_ctx: dict = None):
    d = load_json_safe(path)
    if not validate_engine_output("grype", d):
        return
    matches = d.get("matches") or []
    raw_totals[(target, "grype")] = len(matches)
    engine_counts["grype"] += len(matches)
    for m in matches:
        if not isinstance(m, dict):
            continue
        v = m.get("vulnerability") or {}
        a = m.get("artifact") or {}
        cid = norm_id(v.get("id") or "")
        for rv in m.get("relatedVulnerabilities") or []:
            rvid = rv.get("id") or ""
            if rvid.startswith("CVE-") and not cid.startswith("CVE-"):
                cid = rvid
                break
        pkg = a.get("name") or ""
        ver = a.get("version") or ""
        purl = str(a.get("purl") or "").strip()
        upstreams = a.get("upstreams") or []
        src_name = ""
        src_ver = ""
        if isinstance(upstreams, list) and upstreams and isinstance(upstreams[0], dict):
            src_name = str(upstreams[0].get("name") or "").strip()
            src_ver = str(upstreams[0].get("version") or "").strip()
        locs = a.get("locations") or []
        src_path = str(locs[0].get("path") or "").strip() if (locs and isinstance(locs[0], dict)) else ""
        eco_raw = a.get("type") or "pkg"
        eco_g = normalize_ecosystem(eco_raw, purl=purl)
        use_dpkg = (eco_g == "deb")
        raw_src_guess, _, _ = resolve_source_package(
            eco_g, pkg, normalize_pkg_key(pkg, eco_g), ver,
            purl=purl, engine_src_pkg=src_name, engine_src_ver=src_ver, source_ctx=source_ctx,
        )
        is_meta = (eco_g == "deb" or not eco_g) and is_meta_kernel_pkg(raw_src_guess, pkg, ver)
        fix_obj = v.get("fix") or {}
        fix_state = str(fix_obj.get("state") or "").strip().lower()
        is_fixed = fix_state == "fixed"
        versions = [str(x).strip() for x in (fix_obj.get("versions") or []) if x]
        valid_versions = []
        seen_gv = set()
        for x in versions:
            ok_v = bool(x and not _is_commit_hash(x)) if is_meta else is_valid_fixed(x, ver, use_dpkg=use_dpkg)
            if ok_v and x not in seen_gv:
                seen_gv.add(x)
                valid_versions.append(x)
        fixed_ver, _ = select_nearest_fixed(valid_versions, ver, use_dpkg=use_dpkg, is_meta=is_meta)
        if versions and not valid_versions:
            is_fixed = False
        ke_list = v.get("knownExploited")
        kev = isinstance(ke_list, list) and len(ke_list) > 0
        sev = norm_sev(v.get("severity") or "")
        epss_val = 0.0
        for e in v.get("epss") or []:
            try:
                epss_val = max(epss_val, float(e.get("epss") or 0.0))
            except (TypeError, ValueError):
                pass
        try:
            risk_val = float(v.get("risk") or 0.0)
        except (TypeError, ValueError):
            risk_val = 0.0
        title = (v.get("description") or "").strip()[:260]
        _merge_finding(
            findings,
            target=target,
            cid=cid,
            pkg=pkg,
            ver=ver,
            fixed_ver=fixed_ver,
            is_fixed=is_fixed,
            sev=sev,
            eco=eco_raw,
            engine="grype",
            title=title,
            source_path=src_path,
            epss=epss_val,
            risk=risk_val,
            purl=purl,
            src_pkg=src_name,
            src_ver=src_ver,
            fix_state=fix_state or ("fixed" if is_fixed else "unknown"),
            fixed_candidates=valid_versions,
            kev=kev,
            source_ctx=source_ctx,
        )


def is_osv_vuln_rejected(vuln_obj: dict) -> bool:
    """Return True if an OSV vulnerability object is withdrawn or marked rejected."""
    if not isinstance(vuln_obj, dict):
        return False
    withdrawn = vuln_obj.get("withdrawn")
    if isinstance(withdrawn, str) and withdrawn.strip():
        return True
    if withdrawn and not isinstance(withdrawn, bool):
        return True
    for field in ("details", "summary"):
        txt = str(vuln_obj.get(field) or "")
        if not txt:
            continue
        low = txt.lower()
        if "rejected reason:" in low or "** reject **" in low:
            return True
    return False


def parse_osv(path: str, target: str, findings: dict, engine_counts: dict, raw_totals: dict, source_ctx: dict = None):
    d = load_json_safe(path)
    if not validate_engine_output("osv", d):
        return
    total_groups = 0
    for res in d.get("results") or []:
        if not isinstance(res, dict):
            continue
        src_obj = res.get("source") or {}
        src_path = str(src_obj.get("path") or "").strip() if isinstance(src_obj, dict) else ""
        pkgs_list = res.get("packages") or []
        if not isinstance(pkgs_list, list):
            continue
        for p in pkgs_list:
            if not isinstance(p, dict):
                continue
            pm = p.get("package") or {}
            pkg = str(pm.get("name") or "").strip()
            ver = str(pm.get("version") or "").strip()
            pkg_eco = str(pm.get("ecosystem") or "").strip()
            purl = str(pm.get("purl") or "").strip()
            eco = pkg_eco or "osv"
            eco_g = normalize_ecosystem(eco, purl=purl)
            use_dpkg = (eco_g == "deb")
            raw_src_guess, _, _ = resolve_source_package(
                eco_g, pkg, normalize_pkg_key(pkg, eco_g), ver,
                purl=purl, source_ctx=source_ctx,
            )
            is_meta = (eco_g == "deb" or not eco_g) and is_meta_kernel_pkg(raw_src_guess, pkg, ver)
            vulns_by_id = {v.get("id"): v for v in (p.get("vulnerabilities") or []) if isinstance(v, dict) and v.get("id")}
            groups_list = p.get("groups") or []
            if not isinstance(groups_list, list):
                continue
            for g in groups_list:
                if not isinstance(g, dict):
                    continue
                total_groups += 1
                gids = g.get("ids") or []
                aliases = g.get("aliases") or []
                cid = ""
                for candidate in list(gids) + list(aliases):
                    nc = norm_id(candidate)
                    if nc.startswith("CVE-"):
                        cid = nc
                        break
                if not cid and gids:
                    cid = norm_id(gids[0])
                max_sev_raw = str(g.get("max_severity") or "")
                sev = "UNKNOWN"
                try:
                    score = float(max_sev_raw)
                    if score >= 9.0:
                        sev = "CRITICAL"
                    elif score >= 7.0:
                        sev = "HIGH"
                    elif score >= 4.0:
                        sev = "MEDIUM"
                    elif score > 0:
                        sev = "LOW"
                except ValueError:
                    sev = norm_sev(max_sev_raw)
                fixed_candidates = []
                seen_ov = set()
                title = ""
                osv_ubuntu_sev = ""
                for gid in gids:
                    v = vulns_by_id.get(gid) or {}
                    if not title and v.get("summary"):
                        title = str(v.get("summary")).strip()[:260]
                    for sev_item in v.get("severity") or []:
                        if not isinstance(sev_item, dict):
                            continue
                        if str(sev_item.get("type") or "").strip().lower() == "ubuntu":
                            cand_u = ubuntu_status.normalize_ubuntu_priority(sev_item.get("score") or "")
                            if cand_u and SEV_ORDER.get(cand_u, 0) > SEV_ORDER.get(osv_ubuntu_sev, 0):
                                osv_ubuntu_sev = cand_u
                    for aff in v.get("affected") or []:
                        aff_pkg = aff.get("package") or {}
                        aff_eco = str(aff_pkg.get("ecosystem") or "").strip()
                        aff_name = str(aff_pkg.get("name") or "").strip()
                        if aff_eco and (not pkg_eco or aff_eco.lower() != pkg_eco.lower()):
                            continue
                        if aff_name and (not pkg or aff_name.lower() != pkg.lower()):
                            continue
                        for rng in aff.get("ranges") or []:
                            if str(rng.get("type") or "").upper() == "GIT":
                                continue
                            for ev in rng.get("events") or []:
                                fv = str(ev.get("fixed") or "").strip()
                                if not fv or _is_commit_hash(fv):
                                    continue
                                if (is_meta or is_valid_fixed(fv, ver, use_dpkg=use_dpkg)) and fv not in seen_ov:
                                    seen_ov.add(fv)
                                    fixed_candidates.append(fv)
                osv_rejected = bool(gids) and all(
                    is_osv_vuln_rejected(vulns_by_id.get(gid) or {}) for gid in gids
                )
                fixed_ver, _ = select_nearest_fixed(fixed_candidates, ver, use_dpkg=use_dpkg, is_meta=is_meta)
                _merge_finding(
                    findings,
                    target=target,
                    cid=cid,
                    pkg=pkg,
                    ver=ver,
                    fixed_ver=fixed_ver,
                    is_fixed=bool(fixed_ver),
                    sev=sev,
                    eco=eco,
                    engine="osv",
                    title=title,
                    source_path=src_path,
                    purl=purl,
                    fix_state=("fixed" if fixed_ver else "unknown"),
                    fixed_candidates=fixed_candidates,
                    source_ctx=source_ctx,
                    extra_engine_severities={"osv_ubuntu": osv_ubuntu_sev} if osv_ubuntu_sev else None,
                    osv_rejected=osv_rejected,
                )
    raw_totals[(target, "osv")] = total_groups
    engine_counts["osv"] += total_groups


def _rep_pkg_sort_key(item: dict, source_package: str, eco_group: str) -> tuple:
    """Select representative binary package: source_package exact -> running linux-image/modules -> alphabetical."""
    pname = (item.get("package") or "").strip()
    plow = pname.lower()
    pkey = normalize_pkg_key(pname, eco_group)
    same_src = 0 if (source_package and pkey == source_package) else 1
    kstate = item.get("kernel_state") or "normal"
    if kstate == "running":
        if plow.startswith("linux-image-"):
            kprio = 0
        elif plow.startswith("linux-modules-"):
            kprio = 1
        else:
            kprio = 2
    else:
        kprio = 3
    return (same_src, kprio, plow, item.get("version") or "")


def _aggregate_by_source(raw_records: list) -> list:
    """Aggregate staged binary-level findings by (target, cid, eco_group, source_package)."""
    groups = defaultdict(list)
    for rec in raw_records:
        gkey = (
            rec["target"],
            rec["id"],
            rec.get("eco_group") or "unknown",
            rec.get("source_package") or rec.get("pkg_key") or "",
        )
        groups[gkey].append(rec)

    merged_list = []
    for (target, cid, eco_group, source_package), items in groups.items():
        use_dpkg = (eco_group == "deb")
        non_meta_items = [it for it in items if not it.get("is_meta")]
        rep_pool = non_meta_items if non_meta_items else items
        rep = min(rep_pool, key=lambda it: _rep_pkg_sort_key(it, source_package, eco_group))

        # Deduplicate packages[] cleanly across case variants (preferring lowercase for same normalized key+version)
        pkg_map = {}
        for it in items:
            pname = (it.get("package") or "").strip()
            pver = (it.get("version") or "").strip()
            psrc_ver = (it.get("source_version") or pver).strip()
            if not pname:
                continue
            dedup_k = (normalize_pkg_key(pname, eco_group), pver)
            prev_p = pkg_map.get(dedup_k)
            if prev_p is None:
                pkg_map[dedup_k] = {
                    "name": pname,
                    "version": pver,
                    "source_version": psrc_ver,
                    "is_meta": bool(it.get("is_meta")),
                }
            else:
                if pname == pname.lower() and prev_p["name"] != prev_p["name"].lower():
                    prev_p["name"] = pname
                if not it.get("source_inferred", True) and psrc_ver:
                    prev_p["source_version"] = psrc_ver

        packages_list = sorted(pkg_map.values(), key=lambda p: (p["name"].lower(), p["version"]))
        affected_packages = sorted({p["name"] for p in packages_list if p["name"]}, key=str.lower)
        affected_packages_str = ", ".join(
            f"{p['name']}@{p['version']}" if p["version"] else p["name"]
            for p in packages_list
        )

        # Kernel state of group: running if any non-meta item is running, else rep's state
        if any(it.get("kernel_state") == "running" for it in rep_pool):
            kernel_state = "running"
        else:
            kernel_state = rep.get("kernel_state") or "normal"

        # Aggregate metadata across all items
        all_engines = set()
        all_ecos = set()
        all_paths = []
        engine_fix_details = {}
        merged_engine_sevs = {}
        max_epss = 0.0
        max_risk = 0.0
        title = ""
        src_ver = rep.get("source_version") or rep.get("version") or ""
        src_inferred = all(bool(it.get("source_inferred", True)) for it in items)
        merged_is_meta = not bool(non_meta_items)
        resolved_kernel_source = ""
        resolved_kernel_version = ""
        if merged_is_meta:
            for it in items:
                if not resolved_kernel_version and it.get("resolved_kernel_version"):
                    resolved_kernel_version = str(it.get("resolved_kernel_version") or "").strip()
                    resolved_kernel_source = str(it.get("resolved_kernel_source") or "").strip()
                    break
        group_has_non_rejected = any(
            bool(it.get("has_non_rejected", not bool(it.get("osv_rejected")))) for it in items
        )
        group_osv_rejected = any(bool(it.get("osv_rejected")) for it in items)
        group_is_rejected = group_osv_rejected and (not group_has_non_rejected)

        for it in items:
            all_engines.update(it.get("engines") or ())
            all_ecos.update(it.get("ecos") or ())
            it_eng_sevs = it.get("engine_severities")
            if isinstance(it_eng_sevs, dict) and it_eng_sevs:
                merged_engine_sevs = _merge_engine_severities(merged_engine_sevs, it_eng_sevs)
            elif len(it.get("engines") or ()) == 1 and it.get("severity"):
                only_eng = next(iter(it["engines"]))
                if only_eng:
                    merged_engine_sevs = _merge_engine_severities(merged_engine_sevs, {only_eng: it["severity"]})
            for eng_k, det_v in (it.get("engine_fix_details") or {}).items():
                prev_det = engine_fix_details.get(eng_k)
                if prev_det is None:
                    det_copy = dict(det_v)
                    if "fixed_candidates" not in det_copy:
                        det_copy["fixed_candidates"] = [det_copy["fixed_version"]] if det_copy.get("fixed_version") else []
                    engine_fix_details[eng_k] = det_copy
                else:
                    if det_v.get("state") == "fixed":
                        prev_det["state"] = "fixed"
                    elif prev_det.get("state") in ("", "unknown") and det_v.get("state") in ("not-fixed", "wont-fix"):
                        prev_det["state"] = det_v["state"]
                    prev_cands = list(prev_det.get("fixed_candidates") or [])
                    for dc in (det_v.get("fixed_candidates") or ([det_v.get("fixed_version")] if det_v.get("fixed_version") else [])):
                        if dc and dc not in prev_cands:
                            prev_cands.append(dc)
                    prev_det["fixed_candidates"] = prev_cands
                    if prev_cands:
                        prev_det["fixed_version"], _ = select_nearest_fixed(prev_cands, rep.get("version") or "", use_dpkg=use_dpkg, is_meta=merged_is_meta)
            for sp in it.get("source_paths") or ():
                if sp and sp not in all_paths:
                    all_paths.append(sp)
            max_epss = max(max_epss, float(it.get("epss") or 0.0))
            max_risk = max(max_risk, float(it.get("risk") or 0.0))
            if not title and it.get("title"):
                title = it["title"]
            if not it.get("is_meta") and not it.get("source_inferred", True) and it.get("source_version"):
                src_ver = it["source_version"]

        best_sev, _ = _pick_engine_severity(merged_engine_sevs)
        if best_sev == "UNKNOWN" and not merged_engine_sevs:
            best_sev = norm_sev(rep.get("severity") or "")

        # Aggregate fixed candidates & KEV across items (prefer non-meta items if available)
        rep_ver = rep.get("version") or ""
        kev_flag = any(bool(it.get("kev")) for it in items)
        fix_pool = non_meta_items if non_meta_items else items
        is_fixed = any(bool(it.get("fixed")) for it in fix_pool)
        fixed_candidates = []
        seen_fc = set()
        for it in fix_pool:
            it_cands = it.get("fixed_candidates") or ([it.get("fixed_version")] if it.get("fixed_version") else [])
            for raw_c in it_cands:
                c = str(raw_c or "").strip()
                if not c or _is_commit_hash(c):
                    continue
                if (merged_is_meta or is_valid_fixed(c, rep_ver, use_dpkg=use_dpkg)) and c not in seen_fc:
                    seen_fc.add(c)
                    fixed_candidates.append(c)
        if not fixed_candidates and is_fixed:
            for it in items:
                it_cands = it.get("fixed_candidates") or ([it.get("fixed_version")] if it.get("fixed_version") else [])
                for raw_c in it_cands:
                    c = str(raw_c or "").strip()
                    if not c or _is_commit_hash(c):
                        continue
                    if (merged_is_meta or is_valid_fixed(c, rep_ver, use_dpkg=use_dpkg)) and c not in seen_fc:
                        seen_fc.add(c)
                        fixed_candidates.append(c)
        fixed_ver, cross_major = select_nearest_fixed(fixed_candidates, rep_ver, use_dpkg=use_dpkg, is_meta=merged_is_meta) if is_fixed else ("", False)
        if not merged_is_meta and fixed_ver and not is_valid_fixed(fixed_ver, rep_ver, use_dpkg=use_dpkg):
            fixed_ver = ""
            is_fixed = False
            cross_major = False

        merged_list.append({
            "target": target,
            "id": cid,
            "eco_group": eco_group,
            "source_package": source_package,
            "source_version": src_ver,
            "source_inferred": src_inferred,
            "is_meta": merged_is_meta,
            "resolved_kernel_source": resolved_kernel_source,
            "resolved_kernel_version": resolved_kernel_version,
            "kernel_state": kernel_state,
            "package": rep.get("package") or source_package,
            "pkg_key": normalize_pkg_key(rep.get("package") or source_package, eco_group),
            "version": rep_ver,
            "fixed_candidates": fixed_candidates,
            "fixed_version": fixed_ver,
            "fixed": bool(is_fixed),
            "cross_major": bool(cross_major),
            "kev": kev_flag,
            "osv_rejected": group_osv_rejected,
            "has_non_rejected": group_has_non_rejected,
            "is_rejected": group_is_rejected,
            "severity": best_sev,
            "engine_severities": merged_engine_sevs,
            "epss": max_epss,
            "risk": max_risk,
            "ecos": all_ecos,
            "engines": all_engines,
            "engine_fix_details": engine_fix_details,
            "title": title,
            "source_paths": all_paths,
            "packages": packages_list,
            "affected_packages": affected_packages,
            "affected_packages_str": affected_packages_str,
        })

    return merged_list


def _format_engine_fix_summary(engine_fix_details: dict) -> str:
    if not isinstance(engine_fix_details, dict) or not engine_fix_details:
        return ""
    parts = []
    for eng in sorted(engine_fix_details.keys()):
        det = engine_fix_details[eng] or {}
        st = str(det.get("state") or "unknown").strip()
        fv = str(det.get("fixed_version") or "").strip()
        if fv:
            parts.append(f"{eng}: {st} ({fv})")
        else:
            parts.append(f"{eng}: {st}")
    return "; ".join(parts)


def _is_pro_osv_record(rec: dict) -> bool:
    eco = str(rec.get("ecosystem") or "").strip()
    avail = str(rec.get("availability") or "").lower()
    return eco.startswith("Ubuntu:Pro:") or ("ubuntu pro" in avail)


def resolve_fix_status(
    rec: dict,
    *,
    is_ubuntu_target: bool = False,
    ubuntu_release: str = "",
    ubuntu_db=None,
    source_ctx: dict = None,
) -> dict:
    """Resolve P0-1 fix_status and fix_source after kernel separation and source-package merge.
    Ubuntu deb packages always prioritize Canonical official OSV records over engine fix states.
    Excludes linux-meta* from version comparison and requires ALL non-meta versions >= max_fixed for not_affected.
    """
    eng_summary = _format_engine_fix_summary(rec.get("engine_fix_details") or {})
    eco_group = rec.get("eco_group") or "unknown"

    if is_ubuntu_target and eco_group == "deb":
        if ubuntu_db is not None and getattr(ubuntu_db, "corrupted", False):
            return {
                "fix_status": "unknown",
                "fix_source": "ubuntu_db_corrupted",
                "fixed": False,
                "fixed_version": "",
                "ubuntu_priority": "",
                "engine_fix_summary": eng_summary,
                "db_corrupted": True,
                "db_error": str(getattr(ubuntu_db, "error", "") or "sqlite3.DatabaseError"),
            }
        if ubuntu_db is None or not ubuntu_db.is_available():
            return {
                "fix_status": "unknown",
                "fix_source": "ubuntu_db_missing",
                "fixed": False,
                "fixed_version": "",
                "ubuntu_priority": "",
                "engine_fix_summary": eng_summary,
            }
        if not ubuntu_release:
            return {
                "fix_status": "unknown",
                "fix_source": "ubuntu_version_unknown",
                "fixed": False,
                "fixed_version": "",
                "ubuntu_priority": "",
                "engine_fix_summary": eng_summary,
            }
        src_pkg = (rec.get("source_package") or "").strip().lower()
        if not src_pkg:
            return {
                "fix_status": "unknown",
                "fix_source": "canonical_osv",
                "fixed": False,
                "fixed_version": "",
                "ubuntu_priority": "",
                "engine_fix_summary": eng_summary,
            }

        # Trap 3: exclude linux-meta / linux-meta-* from raw version comparison,
        # but map meta-only kernel findings to the host's installed running kernel version when known.
        comparable_versions = []
        seen_vers = set()
        for p in rec.get("packages") or []:
            if not isinstance(p, dict):
                continue
            pname = str(p.get("name") or "").strip()
            pver = str(p.get("version") or "").strip()
            if p.get("is_meta") or is_meta_kernel_pkg(src_pkg, pname, pver):
                continue
            cand_v = str(p.get("source_version") or p.get("version") or "").strip()
            if cand_v and cand_v not in seen_vers:
                seen_vers.add(cand_v)
                comparable_versions.append(cand_v)

        if not comparable_versions:
            rk_src = str(rec.get("resolved_kernel_source") or "").strip().lower()
            rk_ver = str(rec.get("resolved_kernel_version") or "").strip()
            if not rk_ver and source_ctx is not None:
                meta_hit = resolve_meta_kernel_target(
                    str(rec.get("package") or "").strip(),
                    src_pkg,
                    source_ctx,
                )
                if meta_hit:
                    rk_src = str(meta_hit.get("source_package") or "").strip().lower()
                    rk_ver = str(meta_hit.get("version") or "").strip()
            if rk_ver:
                comparable_versions.append(rk_ver)
                if rk_src:
                    src_pkg = rk_src

        if not comparable_versions:
            return {
                "fix_status": "unknown",
                "fix_source": "canonical_osv",
                "fixed": False,
                "fixed_version": "",
                "ubuntu_priority": "",
                "engine_fix_summary": eng_summary,
            }

        try:
            osv_recs = ubuntu_db.lookup(ubuntu_release, src_pkg, rec.get("id") or "")
        except sqlite3.DatabaseError as exc:
            if hasattr(ubuntu_db, "corrupted"):
                ubuntu_db.corrupted = True
            if hasattr(ubuntu_db, "available"):
                ubuntu_db.available = False
            if hasattr(ubuntu_db, "error") and not ubuntu_db.error:
                ubuntu_db.error = str(exc)
            return {
                "fix_status": "unknown",
                "fix_source": "ubuntu_db_corrupted",
                "fixed": False,
                "fixed_version": "",
                "ubuntu_priority": "",
                "engine_fix_summary": eng_summary,
                "db_corrupted": True,
                "db_error": str(exc),
            }
        if not osv_recs:
            return {
                "fix_status": "unknown",
                "fix_source": "canonical_osv",
                "fixed": False,
                "fixed_version": "",
                "ubuntu_priority": "",
                "engine_fix_summary": eng_summary,
            }

        prio = next((str(r.get("ubuntu_priority") or "").strip() for r in osv_recs if r.get("ubuntu_priority")), "")
        all_fixed = [str(r.get("fixed") or "").strip() for r in osv_recs if str(r.get("fixed") or "").strip() and not _is_commit_hash(str(r.get("fixed") or ""))]
        if not all_fixed:
            return {
                "fix_status": "none",
                "fix_source": "canonical_osv",
                "fixed": False,
                "fixed_version": "",
                "ubuntu_priority": prio,
                "engine_fix_summary": eng_summary,
            }

        std_fixed = [
            str(r.get("fixed") or "").strip()
            for r in osv_recs
            if (not _is_pro_osv_record(r)) and str(r.get("fixed") or "").strip() and not _is_commit_hash(str(r.get("fixed") or ""))
        ]
        pro_fixed = [
            str(r.get("fixed") or "").strip()
            for r in osv_recs
            if _is_pro_osv_record(r) and str(r.get("fixed") or "").strip() and not _is_commit_hash(str(r.get("fixed") or ""))
        ]

        max_all_fixed = max(all_fixed, key=cmp_to_key(dpkg_ver_cmp))
        ref_installed = comparable_versions[0]

        if all(dpkg_ver_cmp(iv, max_all_fixed) >= 0 for iv in comparable_versions):
            return {
                "fix_status": "not_affected",
                "fix_source": "canonical_osv",
                "fixed": False,
                "fixed_version": _clean_fixed_display(max_all_fixed, ref_installed),
                "fixed_candidates": [_clean_fixed_display(v, ref_installed) for v in all_fixed],
                "cross_major": False,
                "ubuntu_priority": prio,
                "engine_fix_summary": eng_summary,
            }

        if std_fixed:
            max_std = max(std_fixed, key=cmp_to_key(dpkg_ver_cmp))
            if any(dpkg_ver_cmp(max_std, iv) > 0 for iv in comparable_versions):
                return {
                    "fix_status": "available",
                    "fix_source": "canonical_osv",
                    "fixed": True,
                    "fixed_version": _clean_fixed_display(max_std, ref_installed),
                    "fixed_candidates": [_clean_fixed_display(v, ref_installed) for v in std_fixed],
                    "cross_major": False,
                    "ubuntu_priority": prio,
                    "engine_fix_summary": eng_summary,
                }

        if pro_fixed:
            max_pro = max(pro_fixed, key=cmp_to_key(dpkg_ver_cmp))
            if any(dpkg_ver_cmp(max_pro, iv) > 0 for iv in comparable_versions):
                return {
                    "fix_status": "pro",
                    "fix_source": "canonical_osv",
                    "fixed": True,
                    "fixed_version": _clean_fixed_display(max_pro, ref_installed),
                    "fixed_candidates": [_clean_fixed_display(v, ref_installed) for v in pro_fixed],
                    "cross_major": False,
                    "ubuntu_priority": prio,
                    "engine_fix_summary": eng_summary,
                }

        return {
            "fix_status": "unknown",
            "fix_source": "canonical_osv",
            "fixed": False,
            "fixed_version": "",
            "fixed_candidates": [],
            "cross_major": False,
            "ubuntu_priority": prio,
            "engine_fix_summary": eng_summary,
        }

    # Non-Ubuntu target or non-deb package: rely on engine-reported fix status with P1-1 nearest-version selection
    use_dpkg = (eco_group == "deb")
    rep_ver = str(rec.get("version") or "").strip()
    is_meta = bool(rec.get("is_meta"))
    cands = []
    seen_c = set()
    for raw_c in (rec.get("fixed_candidates") or ([rec.get("fixed_version")] if rec.get("fixed_version") else [])):
        c = str(raw_c or "").strip()
        if not c or _is_commit_hash(c):
            continue
        if (is_meta or is_valid_fixed(c, rep_ver, use_dpkg=use_dpkg)) and c not in seen_c:
            seen_c.add(c)
            cands.append(c)

    if rec.get("fixed") or cands:
        nearest_ver, is_cross = select_nearest_fixed(cands, rep_ver, use_dpkg=use_dpkg, is_meta=is_meta)
        if rec.get("fixed") or nearest_ver:
            return {
                "fix_status": "available",
                "fix_source": "engine",
                "fixed": True,
                "fixed_version": nearest_ver,
                "fixed_candidates": cands,
                "cross_major": bool(is_cross),
                "ubuntu_priority": "",
                "engine_fix_summary": eng_summary,
            }
    eng_details = rec.get("engine_fix_details") or {}
    grype_det = eng_details.get("grype") or {}
    if str(grype_det.get("state") or "").strip().lower() in ("not-fixed", "wont-fix"):
        return {
            "fix_status": "none",
            "fix_source": "engine",
            "fixed": False,
            "fixed_version": "",
            "fixed_candidates": [],
            "cross_major": False,
            "ubuntu_priority": "",
            "engine_fix_summary": eng_summary,
        }
    return {
        "fix_status": "unknown",
        "fix_source": "engine",
        "fixed": False,
        "fixed_version": "",
        "fixed_candidates": [],
        "cross_major": False,
        "ubuntu_priority": "",
        "engine_fix_summary": eng_summary,
    }


EPSS_TIER_THRESHOLDS = (0.50, 0.10, 0.01)
_SORT_SEV_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def epss_tier(epss_val) -> int:
    """Classify EPSS probability into risk tier 0 (>=0.50), 1 (>=0.10), 2 (>=0.01), 3 (other)."""
    try:
        e = float(epss_val or 0.0)
    except (TypeError, ValueError):
        e = 0.0
    if e >= EPSS_TIER_THRESHOLDS[0]:
        return 0
    if e >= EPSS_TIER_THRESHOLDS[1]:
        return 1
    if e >= EPSS_TIER_THRESHOLDS[2]:
        return 2
    return 3


def finding_sort_key(row: dict) -> tuple:
    """Unified P0-2 risk sort key shared by main report table, build_balanced_embed(), and recommendations.
    Order:
    1. Non-excepted before excepted
    2. KEV (knownExploited) before non-KEV
    3. EPSS tier (>=0.50, >=0.10, >=0.01, other)
    4. Severity (CRITICAL, HIGH, MEDIUM, LOW, other)
    5. Actionable fix_status (available/pro) before others
    6. Raw -epss, -risk, target, cve, source_package, eco_group
    Note: engine_count is intentionally excluded (credibility only).
    """
    sev = str(row.get("severity") or "").upper()
    sev_rank = _SORT_SEV_RANK.get(sev, 4)
    fs = str(row.get("fix_status") or "").strip().lower()
    if not fs:
        fs = "available" if row.get("fixed") else "unknown"
    actionable_rank = 0 if fs in ("available", "pro") else 1
    try:
        epss_val = float(row.get("epss") or 0.0)
    except (TypeError, ValueError):
        epss_val = 0.0
    try:
        risk_val = float(row.get("risk") or 0.0)
    except (TypeError, ValueError):
        risk_val = 0.0
    return (
        1 if row.get("excepted") else 0,
        0 if row.get("kev") else 1,
        epss_tier(epss_val),
        sev_rank,
        actionable_rank,
        -epss_val,
        -risk_val,
        str(row.get("target") or ""),
        str(row.get("id") or row.get("cve") or ""),
        str(row.get("source_package") or ""),
        str(row.get("eco_group") or ""),
    )


def evaluate_host_lamp(
    t_rows: list,
    *,
    incomplete_engines: list = None,
    eng_statuses: dict = None,
    is_ubuntu: bool = False,
    ubuntu_release: str = "",
    ubuntu_db_status: str = "ok",
    eol: bool = False,
    reboot_required: bool = False,
    grype_ran: bool = True,
) -> dict:
    """Evaluate P0-2 4-level host lamp (crit -> incomplete -> warn -> ok) over active findings only."""
    inc_engines = list(incomplete_engines or [])
    incomplete_reasons = []

    if inc_engines:
        if isinstance(eng_statuses, dict) and eng_statuses:
            eng_parts = []
            for e in inc_engines:
                e_name = ENGINE_DISPLAY_NAMES.get(e, e)
                st = str((eng_statuses.get(e) or {}).get("status") or "no_record")
                st_lbl = ENGINE_STATUS_LABELS.get(st, st)
                reason = str((eng_statuses.get(e) or {}).get("reason") or "")
                if reason.startswith("offline_db") or reason in KILLED_REASONS:
                    st_lbl += f"，{engine_reason_text(reason)}"
                eng_parts.append(f"{e_name} {st_lbl}")
            incomplete_reasons.append("、".join(eng_parts))
        else:
            incomplete_reasons.append("、".join(ENGINE_DISPLAY_NAMES.get(e, e) for e in inc_engines) + " 執行異常")

    if is_ubuntu:
        udb_st = str(ubuntu_db_status or "ok").strip().lower()
        if udb_st == "corrupted":
            incomplete_reasons.append("官方索引損壞")
        elif udb_st in ("missing", "unavailable"):
            incomplete_reasons.append("缺少官方索引")
        if not str(ubuntu_release or "").strip():
            incomplete_reasons.append("無法確認 Ubuntu 版本")

    high_unknown_cnt = sum(
        1 for r in t_rows
        if r.get("severity") in ("CRITICAL", "HIGH") and r.get("fix_status") == "unknown"
    )
    if high_unknown_cnt > 0:
        incomplete_reasons.append(f"{high_unknown_cnt} 筆高危漏洞無法確認修補狀態")

    scan_incomplete = bool(incomplete_reasons)
    has_kev = any(bool(r.get("kev")) for r in t_rows)
    has_high_fixable = any(
        r.get("severity") in ("CRITICAL", "HIGH") and r.get("fix_status") in ("available", "pro")
        for r in t_rows
    )
    has_other_fixable = any(r.get("fix_status") in ("available", "pro") for r in t_rows)
    has_high_epss_none = any(
        r.get("fix_status") == "none" and float(r.get("epss") or 0.0) >= 0.10
        for r in t_rows
    )
    high_none_cnt = sum(
        1 for r in t_rows
        if r.get("severity") in ("CRITICAL", "HIGH") and r.get("fix_status") == "none"
    )

    if has_kev or has_high_fixable:
        level = "crit"
        if scan_incomplete:
            label = f"先處理（掃描不完整：{'、'.join(incomplete_reasons)}）"
        else:
            label = "先處理"
    elif scan_incomplete:
        level = "incomplete"
        label = f"掃描不完整（{'、'.join(incomplete_reasons)}）"
    elif eol or reboot_required or has_other_fixable or has_high_epss_none:
        level = "warn"
        label = "排程處理"
    else:
        level = "ok"
        if high_none_cnt > 0:
            label = f"正常（另有 {high_none_cnt} 筆高危目前沒有修補）"
        else:
            label = "正常"

    high_none_note = f"另有 {high_none_cnt} 筆高危目前沒有修補" if (level == "ok" and high_none_cnt > 0) else ""
    kev_note = "" if grype_ran else "未檢查是否已知遭利用"

    return {
        "level": level,
        "label": label,
        "scan_incomplete": scan_incomplete,
        "incomplete_reasons": incomplete_reasons,
        "high_none_count": high_none_cnt,
        "high_none_note": high_none_note,
        "kev_checked": bool(grype_ran),
        "kev_note": kev_note,
    }


def build_recommendations_with_total(active_rows: list, limit: int = 12, pro_views: dict = None) -> tuple:
    """Build P0-2 / P1-1 prioritized recommendations grouped by (target, eco_group, source_package).

    Returns (combined_recommendations, total_actionable_groups).
    - Uses unified finding_sort_key() for priority.
    - Step 2 version aggregation: takes max of Step 1 fixed versions within each group.
    - Lists ALL KEV groups first, followed by non-KEV groups in round-robin across targets.
    """
    groups = defaultdict(list)
    for r in active_rows:
        fs = str(r.get("fix_status") or "").strip().lower()
        if fs not in ("available", "pro") and not r.get("kev"):
            continue
        eco_g = r.get("eco_group") or "unknown"
        src_pkg = r.get("source_package") or r.get("pkg_key") or normalize_pkg_key(r.get("package") or "", eco_g)
        groups[(r["target"], eco_g, src_pkg)].append(r)

    group_items = []
    for (target, eco_g, src_pkg), grp_rows in groups.items():
        sorted_grp = sorted(grp_rows, key=finding_sort_key)
        best_row = sorted_grp[0]
        use_dpkg = (eco_g == "deb")
        cmp_fn = dpkg_ver_cmp if use_dpkg else ver_cmp

        fixable_rows = [r for r in sorted_grp if r.get("fix_status") in ("available", "pro")]
        kev_rows = [r for r in sorted_grp if r.get("kev")]
        has_kev = bool(kev_rows)
        needs_pro = any(r.get("fix_status") == "pro" for r in fixable_rows)

        if fixable_rows:
            fix_vers = [str(r.get("fixed_version") or "").strip() for r in fixable_rows if str(r.get("fixed_version") or "").strip()]
            to_ver = max(fix_vers, key=cmp_to_key(cmp_fn)) if fix_vers else "最新版"
            cross_major = any(bool(r.get("cross_major")) for r in fixable_rows)
            if needs_pro:
                action_text = pro_action_text((pro_views or {}).get(target), src_pkg, to_ver)
                if cross_major:
                    action_text += "（跨主版本，請先測試相容性）"
            else:
                action_text = f"更新 {src_pkg} 至 {to_ver}"
                if cross_major:
                    action_text += "（跨主版本，請先測試相容性）"
        else:
            to_ver = ""
            cross_major = False
            if any(r.get("fix_status") == "unknown" for r in kev_rows) and not any(r.get("fix_status") == "none" for r in kev_rows):
                action_text = "修補狀態未確認（已知遭利用），請先補齊官方索引並評估隔離或緩解措施"
            else:
                action_text = "暫無修補，請先隔離或採取緩解措施"

        from_vers = []
        seen_fv = set()
        for r in sorted_grp:
            v = str(r.get("version") or "").strip()
            if v and v not in seen_fv:
                seen_fv.add(v)
                from_vers.append(v)

        cves = []
        seen_cves = set()
        for r in sorted_grp:
            cid = str(r.get("id") or "")
            if cid and cid not in seen_cves:
                seen_cves.add(cid)
                cves.append(cid)

        group_items.append({
            "target": target,
            "eco_group": eco_g,
            "package": src_pkg,
            "source_package": src_pkg,
            "from_ver": ", ".join(from_vers[:2]),
            "to_ver": to_ver,
            "cross_major": cross_major,
            "needs_pro": needs_pro,
            "has_kev": has_kev,
            "kev_count": len(kev_rows),
            "action_text": action_text,
            "count": len(sorted_grp),
            "high_fixable": sum(1 for r in fixable_rows if r.get("severity") in ("CRITICAL", "HIGH")),
            "max_sev": max((SEV_ORDER.get(r.get("severity"), 0) for r in sorted_grp), default=0),
            "max_eng": max((int(r.get("engine_count") or 0) for r in sorted_grp), default=0),
            "cves": cves[:5],
            "_sort_key": finding_sort_key(best_row),
        })

    group_items.sort(key=lambda g: g["_sort_key"])
    kev_groups = [g for g in group_items if g["has_kev"]]
    non_kev_groups = [g for g in group_items if not g["has_kev"]]

    # Round-robin non-KEV groups across hosts, ordering hosts by their highest-priority group
    by_host = defaultdict(list)
    host_order = []
    for g in non_kev_groups:
        t = g["target"]
        if t not in by_host:
            host_order.append(t)
        by_host[t].append(g)

    rr_non_kev = []
    idx = 0
    active_hosts = list(host_order)
    while active_hosts:
        next_hosts = []
        for t in active_hosts:
            if idx < len(by_host[t]):
                rr_non_kev.append(by_host[t][idx])
                if idx + 1 < len(by_host[t]):
                    next_hosts.append(t)
        active_hosts = next_hosts
        idx += 1

    eff_limit = max(limit, len(kev_groups)) if limit > 0 else len(group_items)
    combined = kev_groups + rr_non_kev[:max(0, eff_limit - len(kev_groups))]
    for g in combined:
        g.pop("_sort_key", None)
    return combined, len(group_items)


def build_recommendations(active_rows: list, limit: int = 12) -> list:
    """Build P0-2 / P1-1 prioritized recommendations grouped by (target, eco_group, source_package)."""
    combined, _ = build_recommendations_with_total(active_rows, limit=limit)
    return combined


def _round_robin_by_target(items: list, limit: int) -> list:
    """Pick up to `limit` items evenly across targets in round-robin order."""
    if limit <= 0 or not items:
        return []
    by_tgt = defaultdict(list)
    for r in items:
        by_tgt[r["target"]].append(r)
    tgts = sorted(by_tgt.keys())
    selected = []
    idx = 0
    rem = limit
    while rem > 0 and tgts:
        next_tgts = []
        for t in tgts:
            if idx < len(by_tgt[t]) and rem > 0:
                selected.append(by_tgt[t][idx])
                rem -= 1
                if idx + 1 < len(by_tgt[t]):
                    next_tgts.append(t)
        tgts = next_tgts
        idx += 1
    return selected


FIX_STATUS_EMBED_ORDER = ("available", "pro", "none", "unknown", "not_affected", "rejected")


def build_balanced_embed(rows: list, max_rows: int = 3000) -> list:
    """Select rows for HTML embed satisfying both Rule A and Rule B:
    - Rule A: ALL kev==True and ALL actionable (available/pro) rows (non-rejected) are mandatory and never dropped.
    - Rule B: Reserve per-fix_status quota (up to 100 each) for none/unknown/not_affected/rejected too, even if
      mandatory items already exceed max_rows.
    - Fill remaining slots up to max(max_rows, mandatory_and_reserved) using unified finding_sort_key().
    """
    def _row_bucket(r):
        if r.get("is_rejected") or r.get("fix_status") == "rejected":
            return "rejected"
        return r.get("fix_status") or ("available" if r.get("fixed") else "unknown")

    def _embed_sort_key(r):
        st = _row_bucket(r)
        tier = 2 if st == "rejected" else (1 if st == "not_affected" else 0)
        return (tier, finding_sort_key(r))

    if max_rows <= 0:
        return []
    if len(rows) <= max_rows:
        selected = list(rows)
        selected.sort(key=_embed_sort_key)
        return selected

    by_status = defaultdict(list)
    for r in rows:
        by_status[_row_bucket(r)].append(r)

    ordered_statuses = [st for st in FIX_STATUS_EMBED_ORDER if by_status.get(st)]
    for st in sorted(by_status.keys()):
        if st not in ordered_statuses and by_status.get(st):
            ordered_statuses.append(st)

    selected = []
    selected_ids = set()

    # Rule A: Include ALL KEV and ALL actionable (available / pro) items unconditionally (excluding rejected CVEs)
    mandatory = [
        r for r in rows
        if _row_bucket(r) != "rejected"
        and (bool(r.get("kev")) or (_row_bucket(r) in ("available", "pro")))
    ]
    mandatory.sort(key=_embed_sort_key)
    for r in mandatory:
        rid = id(r)
        if rid not in selected_ids:
            selected_ids.add(rid)
            selected.append(r)

    # Rule B: Ensure every present fix_status (especially none, unknown, not_affected, rejected) has reserved quota
    base_quota = min(100, max(1, max_rows // max(1, len(ordered_statuses))))
    selected_counts_by_st = Counter(_row_bucket(r) for r in selected)
    for st in ordered_statuses:
        need = max(0, base_quota - selected_counts_by_st.get(st, 0))
        if need <= 0:
            continue
        bucket = sorted([r for r in by_status[st] if id(r) not in selected_ids], key=_embed_sort_key)
        picked = _round_robin_by_target(bucket, need)
        for r in picked:
            rid = id(r)
            if rid not in selected_ids:
                selected_ids.add(rid)
                selected.append(r)

    # Fill any remaining budget up to max_rows using unified finding_sort_key()
    rem = max(0, max_rows - len(selected))
    if rem > 0:
        remaining_rows = [r for r in rows if id(r) not in selected_ids]
        remaining_rows.sort(key=_embed_sort_key)
        for r in remaining_rows[:rem]:
            selected_ids.add(id(r))
            selected.append(r)

    selected.sort(key=_embed_sort_key)
    return selected


def summary_has_engines(doc: dict) -> bool:
    km = (doc or {}).get("key_meta") or {}
    if not km:
        return True
    return any(isinstance(v, dict) and isinstance(v.get("engines"), list) for v in km.values())


def summary_has_canonical_index(doc: dict) -> bool:
    """Return True if summary.json indicates a valid Canonical Ubuntu status index was applied."""
    if not isinstance(doc, dict):
        return False
    db_meta = doc.get("db_metadata")
    ub = None
    if isinstance(db_meta, dict):
        ub = db_meta.get("ubuntu") or (db_meta.get("engines") or {}).get("ubuntu")
    if ub is None and isinstance(doc.get("ubuntu_db"), dict):
        ub = doc.get("ubuntu_db")
    elif ub is None and isinstance(doc.get("ubuntu_db"), bool):
        return bool(doc.get("ubuntu_db"))
    if not isinstance(ub, dict):
        return False
    status = str(ub.get("status") or ub.get("freshness") or "").strip().lower()
    if status in ("missing", "corrupted", "error", "unavailable", "none"):
        return False
    if "present" in ub and not ub.get("present"):
        return False
    if status in ("ok", "stale"):
        return True
    return bool(ub.get("present"))


def build_canonical_diff_notice(prev_has_canonical: bool, cur_has_canonical: bool) -> str:
    """Return warning message when exactly one of two compared reports has a valid Canonical index."""
    if bool(prev_has_canonical) == bool(cur_has_canonical):
        return ""
    if cur_has_canonical:
        side_desc = "本次報告已套用 Canonical 官方漏洞索引，但前次基準報告未套用（或索引損壞）"
    else:
        side_desc = "前次基準報告已套用 Canonical 官方漏洞索引，但本次報告未套用（或索引損壞）"
    return (
        f"注意：{side_desc}。由於僅一方套用 Canonical 官方索引，"
        "增減數字可能源於資料來源與修補判定基準差異，而非主機環境突然惡化或改善。"
    )


def build_scan_mode_diff_notice(cur_summary, base_summary) -> str:
    """Return warning message when both compared reports have explicit, differing scan modes."""
    cur_mode = normalize_scan_mode(cur_summary)
    base_mode = normalize_scan_mode(base_summary)
    if not cur_mode or not base_mode or cur_mode == base_mode:
        return ""
    mode_label = {"online": "線上掃描", "offline": "離線掃描"}
    return (
        f"注意：本次為{mode_label[cur_mode]}、基準為{mode_label[base_mode]}，"
        "兩者使用的漏洞資料來源與快照時間不同，差異筆數可能包含模式差異而非環境實際變化。"
    )


def _norm_cp_from_key(full_key: str) -> tuple:
    parts = full_key.split("|")
    if len(parts) >= 4:
        cid = parts[1]
        eco = parts[2].strip().lower()
        pkg = "|".join(parts[3:]).strip().lower()
        return (cid, eco, pkg)
    cid = parts[1] if len(parts) > 1 else ""
    pkg = parts[2] if len(parts) > 2 else ""
    return (cid, "", pkg.strip().lower())


def _build_cp_map(active_keys: list, target_name: str, meta_dict: dict, eng_filter: str = "") -> dict:
    """Build {(cve, eco, pkg_lower): meta} for a single target, optionally filtered by engine."""
    prefix = target_name + "|"
    out = {}
    for k in active_keys or []:
        if not k.startswith(prefix):
            continue
        raw_m = meta_dict.get(k)
        if eng_filter:
            ems = (raw_m or {}).get("engines") or []
            if eng_filter not in ems:
                continue
        cp = _norm_cp_from_key(k)
        fallback_entry = {"id": cp[0], "eco_group": cp[1], "package": cp[2]} if len(cp) >= 3 else {"id": cp[0], "package": cp[1]}
        entry = dict(raw_m) if isinstance(raw_m, dict) else fallback_entry
        prev_entry = out.get(cp)
        if prev_entry is None:
            out[cp] = entry
        else:
            if SEV_ORDER.get(entry.get("severity", ""), 0) > SEV_ORDER.get(prev_entry.get("severity", ""), 0):
                prev_entry["severity"] = entry.get("severity", "")
            if entry.get("fixed"):
                prev_entry["fixed"] = True
            prev_entry["engines"] = sorted(set(prev_entry.get("engines") or []) | set(entry.get("engines") or []))
    return out


def _summarize_cp_stats(cp_keys, cp_meta_map: dict) -> dict:
    total = 0
    fixable = 0
    high_fixable = 0
    for cp in cp_keys:
        total += 1
        m = cp_meta_map.get(cp) or {}
        if m.get("fixed"):
            fixable += 1
            if m.get("severity") in ("CRITICAL", "HIGH"):
                high_fixable += 1
    return {
        "total": total,
        "fixable": fixable,
        "unfixable": total - fixable,
        "high_fixable": high_fixable,
    }


def _merge_meta_dicts(primary: dict, secondary: dict) -> dict:
    merged = dict(secondary or {})
    if primary:
        merged.update(primary)
    return merged


def _compute_cp_diff_block(
    cur_map: dict,
    prev_map: dict,
    cur_exc_map: dict = None,
    prev_exc_map: dict = None,
    has_exc_diff: bool = False,
) -> dict:
    """Compute resolved/added/persisted/exception-transition counts, fixable breakdowns, and samples."""
    cur_cp = set(cur_map.keys())
    prev_cp = set(prev_map.keys())
    cur_exc_map = cur_exc_map or {}
    prev_exc_map = prev_exc_map or {}
    cur_exc_cp = set(cur_exc_map.keys()) if has_exc_diff else set()
    prev_exc_cp = set(prev_exc_map.keys()) if has_exc_diff else set()

    def _sort_key(meta_src):
        return lambda cp: (
            0 if (meta_src.get(cp) or {}).get("fixed") else 1,
            -SEV_ORDER.get((meta_src.get(cp) or {}).get("severity", ""), 0),
            cp,
        )

    if has_exc_diff:
        reentered_cp = sorted((cur_cp - prev_cp) & prev_exc_cp, key=_sort_key(cur_map))
        newly_excepted_cp = sorted((prev_cp - cur_cp) & cur_exc_cp, key=_sort_key(cur_exc_map))
        added_cp = sorted(cur_cp - prev_cp - prev_exc_cp, key=_sort_key(cur_map))
        resolved_cp = sorted(prev_cp - cur_cp - cur_exc_cp, key=_sort_key(prev_map))
    else:
        reentered_cp = []
        newly_excepted_cp = []
        added_cp = sorted(cur_cp - prev_cp, key=_sort_key(cur_map))
        resolved_cp = sorted(prev_cp - cur_cp, key=_sort_key(prev_map))
    persisted_cnt = len(cur_cp & prev_cp)

    has_fix_meta = (
        (not cur_map or any(isinstance(m.get("fixed"), bool) for m in cur_map.values()))
        and (not prev_map or any(isinstance(m.get("fixed"), bool) for m in prev_map.values()))
    )
    res_st = _summarize_cp_stats(resolved_cp, prev_map)
    add_st = _summarize_cp_stats(added_cp, cur_map)
    prev_st = _summarize_cp_stats(prev_cp, prev_map)
    cur_st = _summarize_cp_stats(cur_cp, cur_map)

    def _enrich_reentered(cp):
        item = dict(cur_map[cp])
        pex = prev_exc_map.get(cp) or {}
        if not item.get("exception_reason") and pex.get("exception_reason"):
            item["exception_reason"] = pex["exception_reason"]
        if not item.get("exception_status") and pex.get("exception_status"):
            item["exception_status"] = pex["exception_status"]
        return item

    def _enrich_newly_exc(cp):
        item = dict(cur_exc_map.get(cp) or {})
        pm = prev_map.get(cp) or {}
        for fld in ("target", "id", "package", "pkg_key", "severity", "fixed", "fixed_version", "engines"):
            if fld not in item and fld in pm:
                item[fld] = pm[fld]
        return item

    return {
        "has_exception_diff": has_exc_diff,
        "resolved_count": res_st["total"],
        "added_count": add_st["total"],
        "persisted_count": persisted_cnt,
        "reentered_count": len(reentered_cp),
        "newly_excepted_count": len(newly_excepted_cp),
        "has_fix_meta": has_fix_meta,
        "resolved_fixable_count": res_st["fixable"],
        "resolved_unfixable_count": res_st["unfixable"],
        "resolved_high_fixable_count": res_st["high_fixable"],
        "added_fixable_count": add_st["fixable"],
        "added_unfixable_count": add_st["unfixable"],
        "added_high_fixable_count": add_st["high_fixable"],
        "prev_fixable": prev_st["fixable"],
        "cur_fixable": cur_st["fixable"],
        "prev_unfixable": prev_st["unfixable"],
        "cur_unfixable": cur_st["unfixable"],
        "prev_high_fixable": prev_st["high_fixable"],
        "cur_high_fixable": cur_st["high_fixable"],
        "resolved_sample": [prev_map[cp] for cp in resolved_cp[:120]],
        "added_sample": [cur_map[cp] for cp in added_cp[:120]],
        "reentered_from_exception": [_enrich_reentered(cp) for cp in reentered_cp[:120]],
        "newly_excepted": [_enrich_newly_exc(cp) for cp in newly_excepted_cp[:120]],
    }


def build_per_host_diff(cur_summary: dict, prev_source: str) -> dict:
    """
    Match each target in cur_summary against its OWN most recent previous snapshot by target_uid.
    Returns {"matched": [...], "unmatched_current": [...], "unmatched_base": [...], "schema_mismatch": bool}.
    prev_source may be either a single previous summary.json path OR the reports root directory.
    """
    cur_has_exc = isinstance(cur_summary.get("excepted_keys"), list)
    cur_has_canonical = summary_has_canonical_index(cur_summary)
    empty_res = {
        "matched": [],
        "unmatched_current": [],
        "unmatched_base": [],
        "has_exception_diff": cur_has_exc,
        "canonical_index_mismatch": False,
        "canonical_index_mismatch_message": "",
        "mode_mismatch": False,
        "mode_mismatch_message": "",
        "schema_mismatch": False,
        "schema_mismatch_message": "",
    }
    if cur_summary.get("schema_version") != SCHEMA_VERSION:
        empty_res["schema_mismatch"] = True
        empty_res["schema_mismatch_message"] = SCHEMA_MISMATCH_MSG
        return empty_res
    if not prev_source or not os.path.exists(prev_source):
        return empty_res
    cur_dir_name = cur_summary.get("report_dir") or ""
    is_dir_source = os.path.isdir(prev_source)
    if is_dir_source:
        cand_files = sorted(glob.glob(os.path.join(prev_source, "*", "summary.json")), reverse=True)
    else:
        cand_files = [prev_source]

    prev_docs = []
    for p in cand_files:
        if os.path.basename(os.path.dirname(p)) == cur_dir_name:
            continue
        doc = load_json_safe(p)
        if isinstance(doc, dict):
            prev_docs.append(doc)
    if not prev_docs:
        return empty_res

    cur_mode = normalize_scan_mode(cur_summary)
    if is_dir_source and cur_mode:
        prev_docs.sort(
            key=lambda d: (
                1 if normalize_scan_mode(d) == cur_mode else 0,
                d.get("generated_at") or "",
                d.get("report_dir") or "",
            ),
            reverse=True,
        )
    else:
        prev_docs.sort(key=lambda d: (d.get("generated_at") or "", d.get("report_dir") or ""), reverse=True)
    if not is_dir_source and prev_docs[0].get("schema_version") != SCHEMA_VERSION:
        return {
            "matched": [],
            "unmatched_current": [],
            "unmatched_base": [],
            "has_exception_diff": False,
            "canonical_index_mismatch": False,
            "canonical_index_mismatch_message": "",
            "mode_mismatch": False,
            "mode_mismatch_message": "",
            "schema_mismatch": True,
            "schema_mismatch_message": SCHEMA_MISMATCH_MSG,
        }

    results = []
    unmatched_current = []
    matched_uids = set()
    matched_latest_names = set()
    latest_prev = prev_docs[0]
    latest_prev_dir = latest_prev.get("report_dir") or ""
    v1_mismatch_count = 0
    v2_match_count = 0

    cur_meta = cur_summary.get("key_meta") or {}
    cur_active = cur_summary.get("active_keys") or []
    cur_excepted = cur_summary.get("excepted_keys") or []
    cur_exc_meta = _merge_meta_dicts(cur_summary.get("excepted_meta"), cur_meta)
    cur_target_meta = cur_summary.get("target_meta") or {}
    cur_pkgs_all = cur_summary.get("packages") or {}

    for tname, tinfo in cur_target_meta.items():
        uid = tinfo.get("target_uid") or ""
        matched_doc = None
        matched_prev_name = None
        for doc in prev_docs:
            ptm = doc.get("target_meta") or {}
            # 1) Match by target_uid (preferred)
            if uid:
                for pname, pinfo in ptm.items():
                    if pinfo.get("target_uid") == uid:
                        matched_doc = doc
                        matched_prev_name = pname
                        break
            # 2) Backward-compat fallback: older summary.json without target_meta
            if not matched_doc and not ptm and tname in (doc.get("targets") or []):
                matched_doc = doc
                matched_prev_name = tname
            if matched_doc:
                break
        if not matched_doc:
            cur_host_map = _build_cp_map(cur_active, tname, cur_meta)
            cur_host_st = _summarize_cp_stats(cur_host_map.keys(), cur_host_map)
            unmatched_current.append({
                "target": tname,
                "target_uid": uid,
                "kind": tinfo.get("kind") or "",
                "image_id": tinfo.get("image_id") or "",
                "active_total": cur_host_st["total"],
                "fixable_total": cur_host_st["fixable"],
                "high_fixable": cur_host_st["high_fixable"],
            })
            continue

        if uid:
            matched_uids.add(uid)
        if (matched_doc.get("report_dir") or "") == latest_prev_dir and matched_prev_name:
            matched_latest_names.add(matched_prev_name)

        if matched_doc.get("schema_version") != SCHEMA_VERSION:
            v1_mismatch_count += 1
            results.append({
                "target": tname,
                "target_uid": uid,
                "base_dir": matched_doc.get("report_dir") or "",
                "base_time": matched_doc.get("generated_at") or "",
                "schema_mismatch": True,
                "schema_mismatch_message": SCHEMA_MISMATCH_MSG,
                "has_engine_diff": False,
                "by_engine": {},
                "has_exception_diff": False,
                "pkg_diff_available": False,
            })
            continue

        v2_match_count += 1

        pmeta = matched_doc.get("key_meta") or {}
        prev_active = matched_doc.get("active_keys") or []
        has_exc_diff = cur_has_exc and isinstance(matched_doc.get("excepted_keys"), list)
        prev_excepted = matched_doc.get("excepted_keys") or []
        prev_exc_meta = _merge_meta_dicts(matched_doc.get("excepted_meta"), pmeta)

        cur_map = _build_cp_map(cur_active, tname, cur_meta)
        prev_map = _build_cp_map(prev_active, matched_prev_name, pmeta)
        cur_exc_map = _build_cp_map(cur_excepted, tname, cur_exc_meta) if has_exc_diff else {}
        prev_exc_map = _build_cp_map(prev_excepted, matched_prev_name, prev_exc_meta) if has_exc_diff else {}
        overall_diff = _compute_cp_diff_block(cur_map, prev_map, cur_exc_map, prev_exc_map, has_exc_diff)

        # Package diff from Syft SBOM
        cpkgs = cur_pkgs_all.get(tname) or {}
        ppkgs = (matched_doc.get("packages") or {}).get(matched_prev_name) or {}
        pkg_upgraded, pkg_added, pkg_removed = [], [], []
        if cpkgs and ppkgs:
            for pname in sorted(set(cpkgs.keys()) | set(ppkgs.keys())):
                ov = ppkgs.get(pname)
                nv = cpkgs.get(pname)
                if ov and nv and ov != nv:
                    pkg_upgraded.append({"name": pname, "old": ov, "new": nv})
                elif nv and not ov:
                    pkg_added.append({"name": pname, "ver": nv})
                elif ov and not nv:
                    pkg_removed.append({"name": pname, "ver": ov})

        prev_img = ((matched_doc.get("target_meta") or {}).get(matched_prev_name) or {}).get("image_id") or ""
        cur_img = tinfo.get("image_id") or ""
        has_engine_diff = summary_has_engines(cur_summary) and summary_has_engines(matched_doc)
        by_engine = {}
        if has_engine_diff:
            for eng in ("trivy", "grype", "osv"):
                c_eng_map = _build_cp_map(cur_active, tname, cur_meta, eng)
                p_eng_map = _build_cp_map(prev_active, matched_prev_name, pmeta, eng)
                c_eng_exc = _build_cp_map(cur_excepted, tname, cur_exc_meta, eng) if has_exc_diff else {}
                p_eng_exc = _build_cp_map(prev_excepted, matched_prev_name, prev_exc_meta, eng) if has_exc_diff else {}
                by_engine[eng] = _compute_cp_diff_block(c_eng_map, p_eng_map, c_eng_exc, p_eng_exc, has_exc_diff)

        prev_has_canonical = summary_has_canonical_index(matched_doc)
        host_canonical_mismatch = (cur_has_canonical != prev_has_canonical)
        host_canonical_msg = build_canonical_diff_notice(prev_has_canonical, cur_has_canonical)
        prev_scan_mode = normalize_scan_mode(matched_doc)
        host_mode_msg = build_scan_mode_diff_notice(cur_summary, matched_doc)
        host_mode_mismatch = bool(host_mode_msg)
        entry = {
            "target": tname,
            "target_uid": uid,
            "base_dir": matched_doc.get("report_dir") or "",
            "base_time": matched_doc.get("generated_at") or "",
            "prev_image_id": prev_img,
            "cur_image_id": cur_img,
            "schema_mismatch": False,
            "schema_mismatch_message": "",
            "cur_has_canonical": cur_has_canonical,
            "prev_has_canonical": prev_has_canonical,
            "canonical_index_mismatch": host_canonical_mismatch,
            "canonical_index_mismatch_message": host_canonical_msg,
            "cur_scan_mode": cur_mode,
            "prev_scan_mode": prev_scan_mode,
            "mode_mismatch": host_mode_mismatch,
            "mode_mismatch_message": host_mode_msg,
            "has_engine_diff": has_engine_diff,
            "by_engine": by_engine,
            "pkg_diff_available": bool(cpkgs and ppkgs),
            "pkg_upgraded": pkg_upgraded[:120],
            "pkg_upgraded_total": len(pkg_upgraded),
            "pkg_added": pkg_added[:80],
            "pkg_added_total": len(pkg_added),
            "pkg_removed": pkg_removed[:80],
            "pkg_removed_total": len(pkg_removed),
        }
        entry.update(overall_diff)
        results.append(entry)

    # Collect hosts from latest_prev (v2 only) that did not match any target in cur_summary
    unmatched_base = []
    if latest_prev.get("schema_version") == SCHEMA_VERSION:
        lptm = latest_prev.get("target_meta") or {}
        lp_meta = latest_prev.get("key_meta") or {}
        lp_active = latest_prev.get("active_keys") or []
        if lptm:
            for pname, pinfo in lptm.items():
                puid = (pinfo or {}).get("target_uid") or ""
                if (puid and puid in matched_uids) or (pname in matched_latest_names):
                    continue
                p_map = _build_cp_map(lp_active, pname, lp_meta)
                p_st = _summarize_cp_stats(p_map.keys(), p_map)
                unmatched_base.append({
                    "target": pname,
                    "target_uid": puid,
                    "kind": (pinfo or {}).get("kind") or "",
                    "base_dir": latest_prev_dir,
                    "base_time": latest_prev.get("generated_at") or "",
                    "active_total": p_st["total"],
                    "fixable_total": p_st["fixable"],
                    "high_fixable": p_st["high_fixable"],
                })
        else:
            for pname in latest_prev.get("targets") or []:
                if pname in matched_latest_names:
                    continue
                p_map = _build_cp_map(lp_active, pname, lp_meta)
                p_st = _summarize_cp_stats(p_map.keys(), p_map)
                unmatched_base.append({
                    "target": pname,
                    "target_uid": "",
                    "kind": "",
                    "base_dir": latest_prev_dir,
                    "base_time": latest_prev.get("generated_at") or "",
                    "active_total": p_st["total"],
                    "fixable_total": p_st["fixable"],
                    "high_fixable": p_st["high_fixable"],
                })

    all_matched_v1 = (v1_mismatch_count > 0 and v2_match_count == 0)
    if all_matched_v1:
        results = []
        unmatched_current = []
        unmatched_base = []

    cur_unmatched_names = {u["target"] for u in unmatched_current}
    base_unmatched_names = {u["target"] for u in unmatched_base}
    for u in unmatched_current:
        u["same_name_in_base"] = u["target"] in base_unmatched_names
    for u in unmatched_base:
        u["same_name_in_current"] = u["target"] in cur_unmatched_names

    v2_results = [h for h in results if not h.get("schema_mismatch")]
    canonical_mismatch = False
    canonical_mismatch_msg = ""
    if v2_results:
        for h in v2_results:
            if h.get("canonical_index_mismatch"):
                canonical_mismatch = True
                canonical_mismatch_msg = h.get("canonical_index_mismatch_message") or ""
                break
    elif not all_matched_v1 and latest_prev.get("schema_version") == SCHEMA_VERSION:
        lp_has_canonical = summary_has_canonical_index(latest_prev)
        if cur_has_canonical != lp_has_canonical:
            canonical_mismatch = True
            canonical_mismatch_msg = build_canonical_diff_notice(lp_has_canonical, cur_has_canonical)
    mode_mismatch = False
    mode_mismatch_msg = ""
    if v2_results:
        for h in v2_results:
            if h.get("mode_mismatch"):
                mode_mismatch = True
                mode_mismatch_msg = h.get("mode_mismatch_message") or ""
                break
    elif not all_matched_v1 and latest_prev.get("schema_version") == SCHEMA_VERSION:
        msg = build_scan_mode_diff_notice(cur_summary, latest_prev)
        if msg:
            mode_mismatch = True
            mode_mismatch_msg = msg
    return {
        "matched": results,
        "unmatched_current": unmatched_current,
        "unmatched_base": unmatched_base,
        "has_exception_diff": all(h["has_exception_diff"] for h in v2_results) if v2_results else cur_has_exc,
        "canonical_index_mismatch": canonical_mismatch,
        "canonical_index_mismatch_message": canonical_mismatch_msg,
        "mode_mismatch": mode_mismatch,
        "mode_mismatch_message": mode_mismatch_msg,
        "schema_mismatch": all_matched_v1,
        "schema_mismatch_message": SCHEMA_MISMATCH_MSG if all_matched_v1 else "",
    }


def update_reports_index(reports_root: str):
    """Scan reports_root/*/summary.json and write sorted (newest-first) index.json."""
    if not reports_root or not os.path.isdir(reports_root):
        return
    entries = []
    for spath in glob.glob(os.path.join(reports_root, "*", "summary.json")):
        dname = os.path.basename(os.path.dirname(spath))
        doc = load_json_safe(spath)
        if not isinstance(doc, dict):
            continue
        kpis = doc.get("kpis") or {}
        kev_total_val = kpis["kev_total"] if ("kev_total" in kpis and kpis["kev_total"] is not None) else None
        entry = {
            "dir": dname,
            "generated_at": doc.get("generated_at") or "",
            "scan_mode": normalize_scan_mode(doc.get("scan_mode")) or "online",
            "schema_version": doc.get("schema_version") or 1,
            "db_metadata": compact_db_metadata(doc.get("db_metadata") or {}),
            "hosts": doc.get("targets") or [],
            "active_count": kpis.get("active_findings", 0),
            "high_fixable": kpis.get("high_fixable", 0),
            "fixable_total": kpis.get("fixable_total", 0),
            "kev_total": kev_total_val,
            "fix_pro": kpis.get("fix_pro", 0),
            "report_url": f"{dname}/report.html",
        }
        if "kev_unchecked_targets" in kpis and kpis["kev_unchecked_targets"] is not None:
            entry["kev_unchecked_targets"] = kpis["kev_unchecked_targets"]
        if "total_targets" in kpis and kpis["total_targets"] is not None:
            entry["total_targets"] = kpis["total_targets"]
        elif "target_count" in kpis and kpis["target_count"] is not None:
            entry["total_targets"] = kpis["target_count"]
        if "fix_available" in kpis:
            entry["fix_available"] = kpis.get("fix_available", 0)
            entry["fix_pro"] = kpis.get("fix_pro", 0)
            entry["fix_none"] = kpis.get("fix_none", 0)
            entry["fix_unknown"] = kpis.get("fix_unknown", 0)
        entries.append(entry)
    entries.sort(key=lambda e: (e["generated_at"], e["dir"]), reverse=True)
    idx_path = os.path.join(reports_root, "index.json")
    _atomic_write(idx_path, lambda f: json.dump(entries, f, ensure_ascii=False, indent=2))


def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except OSError:
        return False


def clean_incomplete_reports(reports_root: str) -> dict:
    """Safely remove interrupted scan directories (has raw/ without complete summary.json + report.html), skipping active scans."""
    if not reports_root or not os.path.isdir(reports_root):
        return {"deleted_count": 0, "deleted": [], "skipped_active": []}
    reports_base = os.path.realpath(reports_root)
    deleted = []
    skipped_active = []
    for entry in sorted(os.listdir(reports_base)):
        if entry.startswith("."):
            continue
        dpath = os.path.join(reports_base, entry)
        if os.path.islink(dpath) or not os.path.isdir(dpath):
            continue
        has_raw = os.path.isdir(os.path.join(dpath, "raw"))
        has_summary = os.path.isfile(os.path.join(dpath, "summary.json"))
        has_report = os.path.isfile(os.path.join(dpath, "report.html"))
        has_diff = os.path.isfile(os.path.join(dpath, "diff.html"))
        if not has_raw or (has_summary and has_report) or has_diff:
            continue
        pid_file = os.path.join(dpath, ".scanning.pid")
        if os.path.isfile(pid_file):
            try:
                with open(pid_file, encoding="utf-8", errors="replace") as pf:
                    raw_pid = pf.read().strip()
                if raw_pid.isdigit() and _is_pid_alive(int(raw_pid)):
                    skipped_active.append(entry)
                    continue
            except OSError:
                skipped_active.append(entry)
                continue
        resolved_d = os.path.realpath(dpath)
        if os.path.dirname(resolved_d) == reports_base:
            shutil.rmtree(resolved_d)
            deleted.append(entry)
    if deleted:
        update_reports_index(reports_base)
    return {
        "deleted_count": len(deleted),
        "deleted": deleted,
        "skipped_active": skipped_active,
    }


def cmd_report(report_dir: str, exceptions_path: str, prev_source: str = "", today_str: str = "", ubuntu_db: str = ""):
    ref_today = (today_str or "").strip() or today_tpe()
    raw_dir = os.path.join(report_dir, "raw")
    targets = load_json_safe(os.path.join(report_dir, "targets.json"))
    if not isinstance(targets, list):
        targets = []
    exc_list = load_exceptions(exceptions_path)
    tool_versions = load_json_safe(os.path.join(report_dir, "tool_versions.json"))
    if not isinstance(tool_versions, dict):
        tool_versions = {}

    invalid_exc_warnings = []
    for idx, e in enumerate(exc_list):
        if not isinstance(e, dict):
            continue
        exp_raw = str(e.get("expires") or "").strip()
        if not exp_raw:
            continue
        st, _ = validate_expiry_date(exp_raw, ref_today)
        if st == "invalid_date":
            eid = str(e.get("id") or e.get("cve") or f"#{idx + 1}").strip()
            etgt = str(e.get("target") or "*").strip() or "*"
            epkg = str(e.get("package") or "*").strip() or "*"
            invalid_exc_warnings.append(f"例外規則 {eid}（{etgt} / {epkg}）到期日格式錯誤：「{exp_raw}」（已視為失效）")

    ubuntu_db_path = resolve_ubuntu_db_path(ubuntu_db)
    findings = {}
    engine_counts = Counter()
    raw_totals = {}
    runtimes = {}
    ubuntu_targets = {}
    packages_by_target = {}
    target_engines = {}
    other_kernels_by_target = {}
    source_ctx_by_target = {}

    for t in targets:
        name = t["name"]
        kind = t.get("kind") or "host-collected"
        tsrc = t.get("src") or ""
        rt = parse_runtime(os.path.join(raw_dir, f"{name}-runtime.json"), name, kind, tsrc)
        rt["kind"] = kind
        runtimes[name] = rt
        target_engines[name] = verify_target_engines(raw_dir, name)
        sbom_path = os.path.join(raw_dir, f"{name}.cdx.json")
        trivy_path = os.path.join(raw_dir, f"{name}-trivy.json")
        packages_by_target[name] = extract_packages_from_sbom(sbom_path)

        ubuntu_info = detect_ubuntu_release(rt, kind, tsrc, sbom_path=sbom_path, trivy_path=trivy_path)

        is_container = _is_container_kind(kind)
        raw_kernel = rt.get("kernel_running") or ""
        run_info = None if is_container else parse_uname_r(raw_kernel)
        is_ubuntu_host = bool(ubuntu_info["is_ubuntu"]) or ("ubuntu" in (rt.get("os_pretty") or "").lower() and not is_container)
        if is_container:
            rt["kernel_unknown"] = False
        elif not _has_uname_r(raw_kernel):
            rt["kernel_unknown"] = True
        elif is_ubuntu_host and run_info is None:
            rt["kernel_unknown"] = True
        else:
            rt["kernel_unknown"] = False
        dpkg_info = {"by_pkg": {}, "installed_pkgs": []}
        if not is_container and tsrc:
            dpkg_path = os.path.join(tsrc, "var", "lib", "dpkg", "status")
            dpkg_info = parse_dpkg_status(dpkg_path)
        sbom_info = parse_sbom_upstreams(sbom_path)
        source_ctx = build_source_context(kind, run_info, dpkg_info=dpkg_info, sbom_info=sbom_info)
        source_ctx_by_target[name] = source_ctx

        for eng, parser_fn, raw_path in (
            ("trivy", parse_trivy, trivy_path),
            ("grype", parse_grype, os.path.join(raw_dir, f"{name}-grype.json")),
            ("osv", parse_osv, os.path.join(raw_dir, f"{name}-osv.json")),
        ):
            local_findings = {}
            local_ec = Counter()
            local_rt = {}
            try:
                parser_fn(raw_path, name, local_findings, local_ec, local_rt, source_ctx=source_ctx)
            except Exception as exc:
                te = target_engines[name]
                prev_ec = (te["engines"].get(eng) or {}).get("exit_code")
                te["engines"][eng] = {
                    "status": "failed",
                    "exit_code": prev_ec,
                    "reason": f"parse_error: {type(exc).__name__}",
                }
                te["incomplete_engines"] = [
                    e for e in ("trivy", "syft", "grype", "osv")
                    if te["engines"].get(e, {}).get("status") in INCOMPLETE_ENGINE_STATUSES
                ]
                te["scan_incomplete"] = True
            else:
                _merge_staged_findings(findings, local_findings)
                engine_counts.update(local_ec)
                raw_totals.update(local_rt)

        # If OS was not identified by os-release/SBOM/Trivy Metadata, check whether deb findings explicitly say ubuntu
        if not ubuntu_info["is_ubuntu"] and ubuntu_info["source"] == "none":
            has_ubuntu_deb = any(
                rec.get("target") == name
                and rec.get("eco_group") == "deb"
                and (
                    rec.get("is_ubuntu_pkg")
                    or any("ubuntu" in str(e).lower() for e in (rec.get("ecos") or ()))
                )
                for rec in findings.values()
            )
            if has_ubuntu_deb:
                ubuntu_info = {"is_ubuntu": True, "release": "", "source": "deb_ecosystem_hint"}

        ubuntu_targets[name] = ubuntu_info

        # P1-4: dynamically calculate Ubuntu support status & EOL from data/ubuntu_releases.json
        if ubuntu_info["is_ubuntu"]:
            sup = ubuntu_status.compute_ubuntu_support(ubuntu_info["release"], today_str=ref_today)
            rt["eol"] = bool(sup["eol"])
            rt["eol_note"] = str(sup["eol_note"])
            rt["ubuntu_release"] = ubuntu_info["release"]
            rt["ubuntu_support_status"] = sup["status"]
        else:
            rt["ubuntu_release"] = ""
            rt["ubuntu_support_status"] = ""

        newer_kpkgs, other_kpkgs = detect_installed_kernel_states(
            kind, run_info, dpkg_info, sbom_info, findings, name,
        )
        if newer_kpkgs:
            rt["reboot_required"] = True
            existing_rp = list(rt.get("reboot_pkgs") or [])
            for npkg in newer_kpkgs:
                if npkg not in existing_rp:
                    existing_rp.append(npkg)
            rt["reboot_pkgs"] = existing_rp
        other_kernels_by_target[name] = other_kpkgs

    # Strict P0-3 processing order:
    # Step 2: Exclude other_kernel / container_kernel FIRST before source-package aggregation & fix/exception evaluation
    excluded_kernel_states = ("other_kernel", "container_kernel")
    other_kernel_raw = [rec for rec in findings.values() if rec.get("kernel_state") in excluded_kernel_states]
    active_candidate_raw = [rec for rec in findings.values() if rec.get("kernel_state") not in excluded_kernel_states]

    # Step 3: Aggregate by (target, cid, eco_group, source_package)
    other_kernel_merged = _aggregate_by_source(other_kernel_raw)
    merged_candidates = _aggregate_by_source(active_candidate_raw)

    udb = ubuntu_status.UbuntuStatusDB(db_path=ubuntu_db_path)
    ubuntu_db_available = bool(udb.is_available())
    ubuntu_db_corrupted = bool(getattr(udb, "corrupted", False))
    ubuntu_db_error = str(getattr(udb, "error", "") or "") if ubuntu_db_corrupted else ""
    try:
        raw_rec_by_row = {}

        def _build_row_item(rec: dict, eval_exc: bool = True) -> dict:
            nonlocal ubuntu_db_corrupted, ubuntu_db_error
            uinfo = ubuntu_targets.get(rec["target"]) or {"is_ubuntu": False, "release": ""}
            is_rejected = bool(rec.get("is_rejected"))
            if is_rejected:
                fix_res = {
                    "fix_status": "rejected",
                    "fix_source": "osv_rejected",
                    "fixed": False,
                    "fixed_version": "",
                    "fixed_candidates": [],
                    "cross_major": False,
                    "ubuntu_priority": "",
                    "engine_fix_summary": _format_engine_fix_summary(rec.get("engine_fix_details") or {}),
                }
            else:
                fix_res = resolve_fix_status(
                    rec,
                    is_ubuntu_target=bool(uinfo.get("is_ubuntu")),
                    ubuntu_release=str(uinfo.get("release") or ""),
                    ubuntu_db=udb,
                    source_ctx=source_ctx_by_target.get(rec["target"]),
                )
            if fix_res.get("db_corrupted") or getattr(udb, "corrupted", False) or fix_res.get("fix_source") == "ubuntu_db_corrupted":
                ubuntu_db_corrupted = True
                if not ubuntu_db_error:
                    ubuntu_db_error = str(fix_res.get("db_error") or getattr(udb, "error", "") or "sqlite3.DatabaseError")
            sev, sev_source = resolve_unified_severity(rec, uinfo, udb)
            if getattr(udb, "corrupted", False):
                ubuntu_db_corrupted = True
                if not ubuntu_db_error:
                    ubuntu_db_error = str(getattr(udb, "error", "") or "sqlite3.DatabaseError")
            fix_status = fix_res["fix_status"]
            fix_source = fix_res["fix_source"]
            eff_fixed = bool(fix_res["fixed"]) and fix_status in ("available", "pro")
            eff_fixed_ver = fix_res["fixed_version"]
            eff_fixed_cands = list(fix_res.get("fixed_candidates") or rec.get("fixed_candidates") or [])
            eff_cross_major = bool(fix_res.get("cross_major")) and eff_fixed
            is_ubuntu_target = bool(uinfo.get("is_ubuntu"))
            fix_note = NON_UBUNTU_FIX_NOTE if ((not is_ubuntu_target) and (not is_rejected) and fix_status in ("none", "unknown")) else ""
            grype_ran = ((target_engines.get(rec["target"]) or {}).get("engines", {}).get("grype", {}).get("status") == "ok")
            kev_val = False if is_rejected else (bool(rec.get("kev")) if grype_ran else False)

            if eval_exc and (not is_rejected) and fix_status != "not_affected":
                exc_eval = evaluate_exception(
                    exc_list,
                    rec["target"],
                    rec["id"],
                    rec["package"],
                    pkg_key=rec.get("pkg_key", ""),
                    today_str=ref_today,
                    source_package=rec.get("source_package", ""),
                    affected_packages=rec.get("affected_packages"),
                )
                exc = exc_eval["rule"] or {}
            else:
                exc_eval = {
                    "excepted": False,
                    "expired_exception": False,
                    "invalid_exception_date": False,
                    "in_triage": False,
                    "partial_exception": "",
                }
                exc = {}
            eng_list = sorted(rec["engines"])
            item = {
                "target": rec["target"],
                "id": rec["id"],
                "eco_group": rec.get("eco_group") or "unknown",
                "source_package": rec.get("source_package") or rec["pkg_key"],
                "source_version": rec.get("source_version") or rec["version"],
                "source_inferred": bool(rec.get("source_inferred", True)),
                "is_meta": bool(rec.get("is_meta", False)),
                "kernel_state": rec.get("kernel_state") or "normal",
                "package": rec["package"],
                "pkg_key": rec.get("pkg_key") or normalize_pkg_key(rec["package"], rec.get("eco_group", "")),
                "version": rec["version"],
                "fixed_candidates": eff_fixed_cands,
                "fixed_version": eff_fixed_ver,
                "fixed": eff_fixed,
                "cross_major": eff_cross_major,
                "cross_major_note": "跨主版本，請先測試相容性" if eff_cross_major else "",
                "kev": kev_val,
                "kev_checked": bool(grype_ran),
                "fix_status": fix_status,
                "fix_source": fix_source,
                "fix_status_label": FIX_STATUS_LABELS.get(fix_status, fix_status),
                "fix_source_label": FIX_SOURCE_LABELS.get(fix_source, fix_source),
                "fix_note": fix_note,
                "is_rejected": is_rejected,
                "ubuntu_priority": fix_res.get("ubuntu_priority") or "",
                "engine_fix_summary": fix_res.get("engine_fix_summary") or "",
                "severity": sev,
                "severity_source": sev_source,
                "epss": round(rec["epss"], 4),
                "risk": round(rec["risk"], 2),
                "ecos": sorted(rec["ecos"]),
                "engines": eng_list,
                "engine_count": len(eng_list),
                "title": rec["title"],
                "source_path": ", ".join(rec.get("source_paths") or []),
                "packages": rec.get("packages") or [{"name": rec["package"], "version": rec["version"], "source_version": rec.get("source_version") or rec["version"], "is_meta": bool(rec.get("is_meta"))}],
                "affected_packages": rec.get("affected_packages") or [rec["package"]],
                "affected_packages_str": rec.get("affected_packages_str") or (f"{rec['package']}@{rec['version']}" if rec["version"] else rec["package"]),
                "excepted": bool(exc_eval["excepted"]),
                "expired_exception": bool(exc_eval["expired_exception"]),
                "invalid_exception_date": bool(exc_eval["invalid_exception_date"]),
                "in_triage": bool(exc_eval["in_triage"]),
                "partial_exception": exc_eval["partial_exception"],
                "exception_reason": exc.get("reason") or "",
                "exception_expires": exc.get("expires") or "",
                "exception_approver": str(exc.get("approver") or "").strip(),
                "exception_ticket": str(exc.get("ticket") or "").strip(),
                "exception_status": str(exc.get("status") or "").strip(),
            }
            raw_rec_by_row[id(item)] = rec
            return item

        # Step 4: Evaluate fix status & exceptions
        rows = []
        for rec in merged_candidates:
            rows.append(_build_row_item(rec, eval_exc=True))

        other_kernel_rows = [_build_row_item(rec, eval_exc=False) for rec in other_kernel_merged]

        # Mid-query DB corruption protection: never mix pre-corruption lookups with post-corruption unknown
        if ubuntu_db_corrupted:
            for item in rows:
                if item.get("is_rejected") or item.get("fix_status") == "rejected":
                    continue
                uinfo = ubuntu_targets.get(item["target"]) or {"is_ubuntu": False}
                if bool(uinfo.get("is_ubuntu")) and item.get("eco_group") == "deb":
                    was_not_affected = (item.get("fix_status") == "not_affected")
                    item["fix_status"] = "unknown"
                    item["fix_source"] = "ubuntu_db_corrupted"
                    item["fix_status_label"] = FIX_STATUS_LABELS["unknown"]
                    item["fix_source_label"] = FIX_SOURCE_LABELS["ubuntu_db_corrupted"]
                    item["fixed"] = False
                    item["fixed_version"] = ""
                    item["cross_major"] = False
                    item["cross_major_note"] = ""
                    item["ubuntu_priority"] = ""
                    orig_rec = raw_rec_by_row.get(id(item))
                    if orig_rec is not None:
                        item["severity"], item["severity_source"] = resolve_unified_severity(orig_rec, uinfo, None)
                    if was_not_affected:
                        exc_eval = evaluate_exception(
                            exc_list,
                            item["target"],
                            item["id"],
                            item["package"],
                            pkg_key=item.get("pkg_key", ""),
                            today_str=ref_today,
                            source_package=item.get("source_package", ""),
                            affected_packages=item.get("affected_packages"),
                        )
                        exc = exc_eval["rule"] or {}
                        item["excepted"] = bool(exc_eval["excepted"])
                        item["expired_exception"] = bool(exc_eval["expired_exception"])
                        item["invalid_exception_date"] = bool(exc_eval["invalid_exception_date"])
                        item["in_triage"] = bool(exc_eval["in_triage"])
                        item["partial_exception"] = exc_eval["partial_exception"]
                        item["exception_reason"] = exc.get("reason") or ""
                        item["exception_expires"] = exc.get("expires") or ""
                        item["exception_approver"] = str(exc.get("approver") or "").strip()
                        item["exception_ticket"] = str(exc.get("ticket") or "").strip()
                        item["exception_status"] = str(exc.get("status") or "").strip()
            for item in other_kernel_rows:
                if item.get("is_rejected") or item.get("fix_status") == "rejected":
                    continue
                uinfo = ubuntu_targets.get(item["target"]) or {"is_ubuntu": False}
                if bool(uinfo.get("is_ubuntu")) and item.get("eco_group") == "deb":
                    item["fix_status"] = "unknown"
                    item["fix_source"] = "ubuntu_db_corrupted"
                    item["fix_status_label"] = FIX_STATUS_LABELS["unknown"]
                    item["fix_source_label"] = FIX_SOURCE_LABELS["ubuntu_db_corrupted"]
                    item["fixed"] = False
                    item["fixed_version"] = ""
                    item["cross_major"] = False
                    item["cross_major_note"] = ""
                    item["ubuntu_priority"] = ""
                    orig_rec = raw_rec_by_row.get(id(item))
                    if orig_rec is not None:
                        item["severity"], item["severity_source"] = resolve_unified_severity(orig_rec, uinfo, None)

        ubuntu_db_available = bool(udb.is_available()) and (not ubuntu_db_corrupted)
        exc_hit_count = sum(1 for item in rows if item["excepted"])
        expired_exc_count = sum(1 for item in rows if item["expired_exception"])
    finally:
        udb.close()

    def _row_sort_key(r):
        tier = 2 if (r.get("is_rejected") or r.get("fix_status") == "rejected") else (1 if r.get("fix_status") == "not_affected" else 0)
        return (tier, finding_sort_key(r))

    rows.sort(key=_row_sort_key)
    other_kernel_rows.sort(key=_row_sort_key)

    csv_path = os.path.join(report_dir, "findings.csv")

    def _write_findings_csv(f):
        w = csv.writer(f)
        w.writerow([
            "Target", "CVE/ID", "Package", "Installed", "Fixed", "FixedVersion",
            "Severity", "EngineCount", "Engines", "EPSS", "Risk",
            "SourcePath", "Title", "Excepted", "ExceptionReason",
            "ExceptionStatus", "ExceptionApprover", "ExceptionTicket",
            "SourcePackage", "FixStatus", "FixSource", "KEV", "KernelState", "AffectedPackages",
            "SeveritySource",
        ])
        for r in rows + other_kernel_rows:
            kev_cell = "未確認" if not r.get("kev_checked") else ("yes" if r.get("kev") else "no")
            w.writerow([
                csv_safe(r["target"]), csv_safe(r["id"]), csv_safe(r["package"]), csv_safe(r["version"]),
                "yes" if r["fix_status"] in ("available", "pro") else "no", csv_safe(r["fixed_version"]), csv_safe(r["severity"]),
                r["engine_count"], csv_safe(",".join(r["engines"])), f"{r['epss']:.4f}", f"{r['risk']:.2f}",
                csv_safe(r["source_path"]), csv_safe(r["title"]),
                "yes" if r["excepted"] else "no", csv_safe(r["exception_reason"]),
                csv_safe(r["exception_status"]), csv_safe(r["exception_approver"]), csv_safe(r["exception_ticket"]),
                csv_safe(r["source_package"]), csv_safe(r["fix_status"]), csv_safe(r["fix_source"]),
                kev_cell, csv_safe(r["kernel_state"]), csv_safe(r["affected_packages_str"]),
                csv_safe(r.get("severity_source") or "unknown"),
            ])

    _atomic_write(csv_path, _write_findings_csv, encoding="utf-8-sig", newline="")

    active_rows = [
        r for r in rows
        if (not r["excepted"])
        and (not r.get("is_rejected"))
        and r.get("fix_status") not in ("not_affected", "rejected")
    ]
    sev_counts = Counter(r["severity"] for r in active_rows)
    kev_total_cnt = sum(1 for r in active_rows if r.get("kev"))
    fix_available_cnt = sum(1 for r in active_rows if r["fix_status"] == "available")
    fix_pro_cnt = sum(1 for r in active_rows if r["fix_status"] == "pro")
    fix_none_cnt = sum(1 for r in active_rows if r["fix_status"] == "none")
    fix_unknown_cnt = sum(1 for r in active_rows if r["fix_status"] == "unknown")
    not_affected_cnt = sum(1 for r in rows if (not r.get("is_rejected")) and r["fix_status"] == "not_affected")
    rejected_cves_cnt = sum(1 for r in rows if r.get("is_rejected") or r.get("fix_status") == "rejected")
    fixable_all = fix_available_cnt + fix_pro_cnt
    unfixable_all = len(active_rows) - fixable_all
    high_fixable = [r for r in active_rows if r["fix_status"] in ("available", "pro") and r["severity"] in ("CRITICAL", "HIGH")]
    consensus_3 = sum(1 for r in active_rows if r["engine_count"] >= 3)
    consensus_2 = sum(1 for r in active_rows if r["engine_count"] == 2)
    single_1 = sum(1 for r in active_rows if r["engine_count"] == 1)

    engine_breakdown = {}
    for eng in ("trivy", "grype", "osv"):
        er = [r for r in active_rows if eng in r["engines"]]
        efix = sum(1 for r in er if r["fixed"])
        st_counts = Counter(target_engines[t["name"]]["engines"][eng]["status"] for t in targets)
        engine_breakdown[eng] = {
            "total": len(er),
            "fixable": efix,
            "unfixable": len(er) - efix,
            "raw_total": engine_counts.get(eng, 0),
            "status_counts": dict(st_counts),
        }

    target_cards = []
    pro_views = {}  # Ubuntu hosts only
    target_meta = {}
    hosts_summary = {}
    host_engine_counts = {}
    blindspots = []
    reboot_count = 0
    eol_count = 0
    incomplete_targets_count = 0
    host_health = Counter()

    ubuntu_db_status = "corrupted" if ubuntu_db_corrupted else ("ok" if ubuntu_db_available else "missing")
    _LAMP_ORDER = {"crit": 0, "incomplete": 1, "warn": 2, "ok": 3}

    for t in targets:
        name = t["name"]
        rt = runtimes[name]
        te = target_engines[name]
        eng_st = te["engines"]
        grype_ran = ((eng_st.get("grype") or {}).get("status") == "ok")

        t_rows = [r for r in active_rows if r["target"] == name]
        t_hi_fix = sum(1 for r in t_rows if r["fixed"] and r["severity"] in ("CRITICAL", "HIGH"))
        t_fix = sum(1 for r in t_rows if r["fixed"])
        t_kev_cnt = sum(1 for r in t_rows if r.get("kev"))
        t_trivy = raw_totals.get((name, "trivy"), 0)
        t_grype = raw_totals.get((name, "grype"), 0)
        t_osv = raw_totals.get((name, "osv"), 0)
        hec = {}
        for eng in ("trivy", "grype", "osv"):
            er = [r for r in t_rows if eng in r["engines"]]
            efix = sum(1 for r in er if r["fixed"])
            st_info = eng_st.get(eng, {})
            hec[eng] = {
                "total": len(er),
                "fixable": efix,
                "unfixable": len(er) - efix,
                "raw_total": raw_totals.get((name, eng), 0),
                "status": st_info.get("status", "no_record"),
                "reason": st_info.get("reason", ""),
            }
        host_engine_counts[name] = hec
        if rt["reboot_required"]:
            reboot_count += 1
        if rt["eol"]:
            eol_count += 1

        for eng in ("trivy", "syft", "grype", "osv"):
            st = eng_st[eng]["status"]
            if st in INCOMPLETE_ENGINE_STATUSES:
                st_txt = ENGINE_STATUS_LABELS.get(st, st)
                rsn = engine_reason_text(eng_st[eng].get("reason") or "")
                rsn_txt = f"（{rsn}）" if rsn else ""
                blindspots.append(f"{name}：{ENGINE_DISPLAY_NAMES[eng]} {st_txt}{rsn_txt}，此主機掃描不完整")

        other_max = max(t_grype, t_osv, t_trivy)
        if other_max > 0:
            zero_engines = []
            if t_trivy == 0 and eng_st["trivy"]["status"] == "ok":
                zero_engines.append("Trivy")
            if t_grype == 0 and eng_st["grype"]["status"] == "ok":
                zero_engines.append("Grype")
            if t_osv == 0 and eng_st["osv"]["status"] == "ok":
                zero_engines.append("OSV-Scanner")
            if zero_engines:
                reason = "（可能已過標準支援期，或資料庫尚未涵蓋此版本）" if rt["eol"] else "（建議搭配其他工具結果一起判讀）"
                blindspots.append(f"{name}：{', '.join(zero_engines)} 回報 0 筆，但其他工具最多找到 {other_max} 筆{reason}")

        uinfo_card = ubuntu_targets.get(name) or {"is_ubuntu": False, "release": ""}
        is_ubuntu_card = bool(uinfo_card.get("is_ubuntu"))
        if is_ubuntu_card and not _is_container_kind(rt["kind"]):
            pro_views[name] = pro_view(rt["pro_status"], ref_today)
            pro_text = pro_views[name]["text"]
        elif _is_container_kind(rt["kind"]) or uinfo_card.get("source") not in (None, "none"):
            pro_text = "不適用"
        else:
            pro_text = "未確認"
        lamp = evaluate_host_lamp(
            t_rows,
            incomplete_engines=te["incomplete_engines"],
            eng_statuses=eng_st,
            is_ubuntu=is_ubuntu_card,
            ubuntu_release=str(uinfo_card.get("release") or ""),
            ubuntu_db_status=ubuntu_db_status,
            eol=bool(rt["eol"]),
            reboot_required=bool(rt["reboot_required"]),
            grype_ran=grype_ran,
        )
        level = lamp["level"]
        label = lamp["label"]
        scan_incomplete = bool(lamp["scan_incomplete"])
        if scan_incomplete:
            incomplete_targets_count += 1
        host_health[level] += 1

        target_meta[name] = {
            "target_uid": rt["target_uid"],
            "kind": rt["kind"],
            "image_id": rt["image_id"],
            "container_id": rt["container_id"],
        }
        hosts_summary[name] = {
            "name": name,
            "target_uid": rt["target_uid"],
            "kind": rt["kind"],
            "owner": rt["host_owner"],
            "host": rt["host_addr"],
            "port": rt["host_port"],
            "user": rt["host_user"],
            "notes": rt["host_notes"],
        }
        target_cards.append({
            "name": name,
            "target_uid": rt["target_uid"],
            "image_id": rt["image_id"],
            "kind_label": KIND_LABEL.get(rt["kind"], rt["kind"]),
            "is_container": _is_container_kind(rt["kind"]),
            "is_ubuntu": is_ubuntu_card,
            "fix_note": "" if is_ubuntu_card else NON_UBUNTU_FIX_NOTE,
            "level": level,
            "label": label,
            "scan_incomplete": scan_incomplete,
            "incomplete_reasons": lamp["incomplete_reasons"],
            "high_none_count": lamp["high_none_count"],
            "high_none_note": lamp["high_none_note"],
            "grype_ran": grype_ran,
            "kev_checked": lamp["kev_checked"],
            "kev_note": lamp["kev_note"],
            "kev_count": t_kev_cnt,
            "incomplete_engines": te["incomplete_engines"],
            "engine_statuses": eng_st,
            "os_pretty": rt["os_pretty"],
            "kernel_running": rt["kernel_running"],
            "kernel_unknown": bool(rt.get("kernel_unknown")),
            "other_kernels": other_kernels_by_target.get(name) or [],
            "other_kernel_count": sum(1 for okr in other_kernel_rows if okr["target"] == name),
            "reboot_required": rt["reboot_required"],
            "reboot_pkgs": rt["reboot_pkgs"],
            "livepatch": rt["livepatch"],
            "pro_text": pro_text,
            "pro_needed": sum(1 for r in t_rows if r["fix_status"] == "pro"),
            "eol": rt["eol"],
            "eol_note": rt["eol_note"],
            "ubuntu_release": rt.get("ubuntu_release") or "",
            "ubuntu_support_status": rt.get("ubuntu_support_status") or "",
            "owner": rt["host_owner"],
            "host_addr": rt["host_addr"],
            "host_port": rt["host_port"],
            "host_user": rt["host_user"],
            "host_notes": rt["host_notes"],
            "active_total": len(t_rows),
            "fixable_total": t_fix,
            "high_fixable": t_hi_fix,
            "trivy": t_trivy,
            "grype": t_grype,
            "osv": t_osv,
            "pkg_count": len(packages_by_target.get(name) or {}),
            "module_count": len(rt["modules"]),
            "modules": rt["modules"],
        })

    target_cards.sort(key=lambda c: (
        _LAMP_ORDER.get(c.get("level") or "ok", 9),
        -int(c.get("kev_count") or 0),
        -int(c.get("high_fixable") or 0),
        -int(c.get("fixable_total") or 0),
        str(c.get("name") or ""),
    ))

    top_actions, recommendations_total = build_recommendations_with_total(active_rows, limit=12, pro_views=pro_views)
    recommendations_shown = len(top_actions)
    total_targets_cnt = len(targets)
    grype_checked_targets_cnt = sum(
        1 for t in targets
        if ((target_engines[t["name"]].get("engines") or {}).get("grype") or {}).get("status") == "ok"
    )
    kev_unchecked_targets_cnt = total_targets_cnt - grype_checked_targets_cnt

    db_metadata = collect_db_metadata(ubuntu_db=ubuntu_db_path, today_str=ref_today)
    if ubuntu_db_corrupted:
        db_metadata["ubuntu"]["status"] = "corrupted"
        db_metadata["ubuntu"]["freshness"] = "corrupted"
        db_metadata["ubuntu"]["error"] = ubuntu_db_error or db_metadata["ubuntu"].get("error") or "sqlite3.DatabaseError"
        db_metadata["engines"]["ubuntu"] = dict(db_metadata["ubuntu"])
    scan_mode = get_scan_mode()
    offline_guard = load_json_safe(os.path.join(raw_dir, "offline_guard.json"))
    if isinstance(offline_guard, dict):
        scan_mode = "offline"  # 重新產生報告時，以掃描當下的紀錄為準
    offline_notice = build_offline_notice(scan_mode, offline_guard, ref_today, raw_dir)

    key_meta = {}
    excepted_meta = {}
    for r in rows:
        if r.get("is_rejected") or r.get("fix_status") in ("not_affected", "rejected"):
            continue
        eco_g = r.get("eco_group") or "unknown"
        src_pkg = r.get("source_package") or r.get("pkg_key") or normalize_pkg_key(r["package"], eco_g)
        pkg_key = r.get("pkg_key") or normalize_pkg_key(r["package"], eco_g)
        km_key = f"{r['target']}|{r['id']}|{eco_g}|{src_pkg}"
        target_dict = excepted_meta if r["excepted"] else key_meta
        existing = target_dict.get(km_key)
        if existing is None:
            entry = {
                "target": r["target"],
                "id": r["id"],
                "eco_group": eco_g,
                "source_package": src_pkg,
                "package": r["package"],
                "pkg_key": pkg_key,
                "affected_packages": list(r.get("affected_packages") or [r["package"]]),
                "severity": r["severity"],
                "severity_source": r.get("severity_source") or "unknown",
                "fixed": r["fixed"],
                "fixed_version": r["fixed_version"],
                "fixed_candidates": list(r.get("fixed_candidates") or []),
                "cross_major": bool(r.get("cross_major")),
                "kev": bool(r.get("kev")),
                "kev_checked": bool(r.get("kev_checked")),
                "fix_status": r["fix_status"],
                "fix_source": r["fix_source"],
                "engines": list(r["engines"]),
            }
            if r["excepted"] or r.get("exception_reason"):
                entry["exception_reason"] = r.get("exception_reason") or ""
            if r["excepted"] or r.get("exception_status"):
                entry["exception_status"] = r.get("exception_status") or ""
            target_dict[km_key] = entry
        else:
            if SEV_ORDER.get(r["severity"], 0) > SEV_ORDER.get(existing["severity"], 0):
                existing["severity"] = r["severity"]
                existing["severity_source"] = r.get("severity_source") or existing.get("severity_source") or "unknown"
            if r.get("kev"):
                existing["kev"] = True
            existing_cands = list(existing.get("fixed_candidates") or [])
            for c in (r.get("fixed_candidates") or ([r.get("fixed_version")] if r.get("fixed_version") else [])):
                if c and c not in existing_cands:
                    existing_cands.append(c)
            existing["fixed_candidates"] = existing_cands
            if r["fixed"]:
                existing["fixed"] = True
                use_dpkg = (eco_g == "deb")
                if r.get("fix_source") == "canonical_osv":
                    vers = [v for v in (existing.get("fixed_version"), r.get("fixed_version")) if v]
                    if vers:
                        existing["fixed_version"] = max(vers, key=cmp_to_key(dpkg_ver_cmp))
                else:
                    chosen_fv, is_cross = select_nearest_fixed(existing_cands, r.get("version") or "", use_dpkg=use_dpkg, is_meta=bool(r.get("is_meta")))
                    if chosen_fv:
                        existing["fixed_version"] = chosen_fv
                        existing["cross_major"] = bool(is_cross)
                    elif r["fixed_version"]:
                        existing["fixed_version"] = r["fixed_version"]
            existing["engines"] = sorted(set(existing["engines"]) | set(r["engines"]))
            if not existing.get("exception_reason") and r.get("exception_reason"):
                existing["exception_reason"] = r["exception_reason"]
            if not existing.get("exception_status") and r.get("exception_status"):
                existing["exception_status"] = r["exception_status"]

    summary = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": now_tpe(),
        "report_dir": os.path.basename(report_dir),
        "scan_mode": scan_mode,
        "offline_guard": offline_guard if isinstance(offline_guard, dict) else None,
        "db_metadata": db_metadata,
        "tool_versions": tool_versions,
        "targets": [t["name"] for t in targets],
        "target_meta": target_meta,
        "hosts": hosts_summary,
        "pro_status": {t["name"]: runtimes[t["name"]]["pro_status"] for t in targets},
        "packages": packages_by_target,
        "kpis": {
            "target_count": total_targets_cnt,
            "total_targets": total_targets_cnt,
            "grype_checked_targets": grype_checked_targets_cnt,
            "kev_unchecked_targets": kev_unchecked_targets_cnt,
            "active_findings": len(active_rows),
            "kev_total": kev_total_cnt,
            "recommendations_total": recommendations_total,
            "recommendations_shown": recommendations_shown,
            "fixable_total": fixable_all,
            "unfixable_total": unfixable_all,
            "fix_available": fix_available_cnt,
            "fix_pro": fix_pro_cnt,
            "fix_none": fix_none_cnt,
            "fix_unknown": fix_unknown_cnt,
            "not_affected": not_affected_cnt,
            "rejected_cves": rejected_cves_cnt,
            "high_fixable": len(high_fixable),
            "reboot_required": reboot_count,
            "eol_targets": eol_count,
            "incomplete_targets": incomplete_targets_count,
            "excepted_count": exc_hit_count,
            "expired_exceptions": expired_exc_count,
            "invalid_exception_dates": len(invalid_exc_warnings),
            "other_kernel": len(other_kernel_rows),
            "consensus_3": consensus_3,
            "consensus_2": consensus_2,
            "single_1": single_1,
        },
        "engine_counts": dict(engine_counts),
        "engine_breakdown": engine_breakdown,
        "host_engine_counts": host_engine_counts,
        "target_engines": target_engines,
        "active_keys": sorted(key_meta.keys()),
        "excepted_keys": sorted(excepted_meta.keys()),
        "key_meta": key_meta,
        "excepted_meta": excepted_meta,
    }
    _atomic_write(
        os.path.join(report_dir, "summary.json"),
        lambda f: json.dump(summary, f, ensure_ascii=False, indent=2),
    )

    index_dir = prev_source if (prev_source and os.path.isdir(prev_source)) else os.path.dirname(os.path.abspath(report_dir))
    update_reports_index(index_dir)

    diff_res = build_per_host_diff(summary, prev_source)
    host_diffs = diff_res["matched"]
    diff_unmatched = {
        "unmatched_current": diff_res["unmatched_current"],
        "unmatched_base": diff_res["unmatched_base"],
    }
    embedded_rows = build_balanced_embed(rows, max_rows=3000)

    def _row_status(r):
        if r.get("is_rejected") or r.get("fix_status") == "rejected":
            return "rejected"
        return r.get("fix_status") or ("available" if r.get("fixed") else "unknown")

    def _is_active(r):
        return (not r.get("is_rejected")) and _row_status(r) not in ("not_affected", "rejected")

    def _is_kev_confirmed(r):
        return (not r.get("is_rejected")) and bool(r.get("kev")) and (r.get("kev_checked") is not False)

    def _is_fixed(r):
        return (not r.get("is_rejected")) and bool(r.get("fixed"))

    fix_status_totals = {
        st: sum(1 for r in rows if _row_status(r) == st)
        for st in FIX_STATUS_EMBED_ORDER
    }
    fix_status_embedded = {
        st: sum(1 for r in embedded_rows if _row_status(r) == st)
        for st in FIX_STATUS_EMBED_ORDER
    }

    by_target_stats = {}
    all_target_names = list(dict.fromkeys([t["name"] for t in targets] + [r["target"] for r in rows]))
    for tname in all_target_names:
        t_all = [r for r in rows if r.get("target") == tname]
        t_emb = [r for r in embedded_rows if r.get("target") == tname]
        by_target_stats[tname] = {
            "total": len(t_all),
            "embedded": len(t_emb),
            "active_total": sum(1 for r in t_all if _is_active(r)),
            "active_embedded": sum(1 for r in t_emb if _is_active(r)),
            "by_status": {
                st: {
                    "total": sum(1 for r in t_all if _row_status(r) == st),
                    "embedded": sum(1 for r in t_emb if _row_status(r) == st),
                }
                for st in FIX_STATUS_EMBED_ORDER
            },
        }

    by_sev_stats = {}
    for sev_name in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NEGLIGIBLE", "UNKNOWN"):
        s_all = [r for r in rows if r.get("severity") == sev_name]
        s_emb = [r for r in embedded_rows if r.get("severity") == sev_name]
        if s_all or s_emb:
            by_sev_stats[sev_name] = {
                "total": len(s_all),
                "embedded": len(s_emb),
                "active_total": sum(1 for r in s_all if _is_active(r)),
                "active_embedded": sum(1 for r in s_emb if _is_active(r)),
            }

    embed_stats = {
        "total": len(rows),
        "embedded": len(embedded_rows),
        "active_total": sum(1 for r in rows if _is_active(r)),
        "active_embedded": sum(1 for r in embedded_rows if _is_active(r)),
        "by_status": {
            st: {"total": fix_status_totals[st], "embedded": fix_status_embedded[st]}
            for st in FIX_STATUS_EMBED_ORDER
        },
        "rejected": {
            "total": fix_status_totals["rejected"],
            "embedded": fix_status_embedded["rejected"],
        },
        "kev": {
            "total": sum(1 for r in rows if _is_kev_confirmed(r)),
            "embedded": sum(1 for r in embedded_rows if _is_kev_confirmed(r)),
            "active_total": sum(1 for r in rows if _is_kev_confirmed(r) and _is_active(r)),
            "active_embedded": sum(1 for r in embedded_rows if _is_kev_confirmed(r) and _is_active(r)),
        },
        "fixed": {
            "total": sum(1 for r in rows if _is_fixed(r)),
            "embedded": sum(1 for r in embedded_rows if _is_fixed(r)),
            "active_total": sum(1 for r in rows if _is_fixed(r) and _is_active(r)),
            "active_embedded": sum(1 for r in embedded_rows if _is_fixed(r) and _is_active(r)),
        },
        "non_excepted": {
            "total": sum(1 for r in rows if not r.get("excepted")),
            "embedded": sum(1 for r in embedded_rows if not r.get("excepted")),
            "active_total": sum(1 for r in rows if (not r.get("excepted")) and _is_active(r)),
            "active_embedded": sum(1 for r in embedded_rows if (not r.get("excepted")) and _is_active(r)),
        },
        "by_target": by_target_stats,
        "by_severity": by_sev_stats,
    }

    payload = json.dumps({
        "schema_version": SCHEMA_VERSION,
        "generated_at": summary["generated_at"],
        "report_dir": summary["report_dir"],
        "offline_notice": offline_notice,
        "db_metadata": db_metadata,
        "tool_versions": tool_versions,
        "kpis": summary["kpis"],
        "exception_warnings": invalid_exc_warnings,
        "sev_counts": dict(sev_counts),
        "host_health": dict(host_health),
        "engine_counts": summary["engine_counts"],
        "engine_breakdown": engine_breakdown,
        "host_engine_counts": host_engine_counts,
        "target_engines": target_engines,
        "target_cards": target_cards,
        "top_actions": top_actions,
        "pro_summary": pro_summary_text([v["state"] for v in pro_views.values()]),
        "recommendations": top_actions,
        "recommendations_total": recommendations_total,
        "recommendations_shown": recommendations_shown,
        "blindspots": blindspots,
        "host_diffs": host_diffs,
        "diff_unmatched": diff_unmatched,
        "diff_canonical_mismatch": bool(diff_res.get("canonical_index_mismatch")),
        "diff_canonical_mismatch_message": diff_res.get("canonical_index_mismatch_message") or "",
        "diff_mode_mismatch": bool(diff_res.get("mode_mismatch")),
        "diff_mode_mismatch_message": diff_res.get("mode_mismatch_message") or "",
        "diff_schema_mismatch": bool(diff_res.get("schema_mismatch")),
        "diff_schema_mismatch_message": diff_res.get("schema_mismatch_message") or "",
        "rows": embedded_rows,
        "rows_total": len(rows),
        "embed_stats": embed_stats,
        "fix_status_counts": embed_stats["by_status"],
    }, ensure_ascii=False).replace("</", "<\\/")

    html_template = """<!doctype html>
<html lang="zh-Hant">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>弱點掃描報告｜ucss-pack</title>
<style>
:root {
  --orange:#E95420; --aub:#2C001E; --aub2:#5E2750; --aub3:#772953;
  --bg:#F5F5F5; --card:#FFFFFF; --line:#DEDEDE; --text:#1A1A1A; --muted:#5A5A5A;
  --ok:#0E8420; --warn:#B07A00; --crit:#C7162B;
}
* { box-sizing:border-box; }
body { margin:0; font-family:'Ubuntu','Noto Sans TC',system-ui,-apple-system,'PingFang TC','Microsoft JhengHei',sans-serif; background:var(--bg); color:var(--text); line-height:1.55; }
header { background:var(--aub); color:#fff; padding:18px 24px 0; }
.head-top { max-width:1280px; margin:0 auto; display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px; padding-bottom:14px; }
.head-top h1 { margin:0; font-size:20px; font-weight:600; }
.head-sub { font-size:12px; opacity:.82; margin-top:2px; }
.ver-strip { display:flex; flex-wrap:wrap; gap:6px; margin-top:6px; }
.ver-pill { background:rgba(255,255,255,.12); color:#F5EDF2; border:1px solid rgba(255,255,255,.22); padding:2px 8px; border-radius:4px; font-size:11.5px; font-family:'Ubuntu Mono','SF Mono',monospace; }
.badge-ver { background:var(--orange); color:#fff; padding:3px 10px; border-radius:999px; font-size:11.5px; font-weight:600; }
nav.tabs { max-width:1280px; margin:0 auto; display:flex; gap:4px; overflow-x:auto; }
nav.tabs button { background:transparent; color:#E8DCE3; border:0; border-bottom:3px solid transparent; padding:10px 16px; font-size:13.5px; cursor:pointer; white-space:nowrap; font-family:inherit; }
nav.tabs button:hover { color:#fff; background:rgba(255,255,255,.06); }
nav.tabs button.active { color:#fff; border-bottom-color:var(--orange); font-weight:600; background:rgba(255,255,255,.09); border-radius:6px 6px 0 0; }
main { max-width:1280px; margin:20px auto; padding:0 18px 48px; }
.panel { display:none; }
.panel.active { display:block; }
.card { background:var(--card); border:1px solid var(--line); border-radius:8px; padding:18px 20px; margin-bottom:16px; }
h2 { margin:0 0 12px; font-size:16px; color:var(--aub); border-left:4px solid var(--orange); padding-left:10px; }
h3 { margin:14px 0 8px; font-size:14px; color:var(--aub2); }
.kpis { display:grid; grid-template-columns:repeat(auto-fit,minmax(145px,1fr)); gap:12px; margin-bottom:16px; }
.kpi { background:var(--bg); border:1px solid var(--line); border-radius:6px; padding:12px 14px; }
.kpi .val { font-size:25px; font-weight:700; color:var(--aub); line-height:1.15; }
.kpi.crit .val { color:var(--crit); }
.kpi.warn .val { color:var(--warn); }
.kpi.ok .val { color:var(--ok); }
.kpi .lbl { font-size:12px; color:var(--muted); margin-top:4px; }
.kpi .sub { font-size:11.5px; color:var(--muted); margin-top:3px; line-height:1.35; }
.charts { display:grid; grid-template-columns:repeat(auto-fit,minmax(260px,1fr)); gap:16px; }
.chart-box { border:1px solid var(--line); border-radius:8px; padding:14px; display:flex; align-items:center; gap:16px; background:#fff; }
.chart-legend { font-size:12.5px; line-height:1.7; }
.dot { display:inline-block; width:10px; height:10px; border-radius:50%; margin-right:6px; vertical-align:middle; }
.action-list { list-style:none; padding:0; margin:0; }
.action-list li { padding:10px 12px; border:1px solid var(--line); border-radius:6px; margin-bottom:8px; display:flex; justify-content:space-between; gap:12px; align-items:center; flex-wrap:wrap; }
.host-acc { border:1px solid var(--line); border-left:4px solid var(--ok); border-radius:6px; margin-bottom:10px; background:#fff; overflow:hidden; }
.host-acc.crit { border-left-color:var(--crit); }
.host-acc.warn { border-left-color:var(--warn); }
.host-acc.eol { border-left-color:var(--orange); }
.host-acc.incomplete { border-left-color:#D46010; }
.host-acc summary { list-style:none; padding:12px 16px; cursor:pointer; display:flex; justify-content:space-between; align-items:center; gap:12px; flex-wrap:wrap; }
.host-acc summary::-webkit-details-marker { display:none; }
.host-acc summary:hover { background:#FAFAFA; }
.host-body { padding:12px 16px 16px; border-top:1px solid #EFEFEF; background:#FCFCFC; display:grid; grid-template-columns:repeat(auto-fit,minmax(210px,1fr)); gap:10px; font-size:13px; }
.kv b { color:var(--muted); font-weight:500; font-size:11.5px; display:block; }
.pill { display:inline-block; font-size:11px; padding:2px 8px; border-radius:999px; color:#fff; font-weight:600; white-space:nowrap; max-width:100%; }
.pill.wrap-pill { white-space:normal; overflow-wrap:anywhere; line-height:1.35; }
.tag-list { display:flex; flex-wrap:wrap; gap:4px; margin-top:4px; }
.pill.crit { background:var(--crit); } .pill.warn { background:var(--warn); } .pill.ok { background:var(--ok); }
.pill.eol { background:#5E2750; } .pill.eol-alert { background:var(--orange); } .pill.incomplete { background:#D46010; } .pill.eng { background:var(--aub2); } .pill.exc { background:#666; }
.diff-unmatched-card { border:1px solid #F2C4AE; border-left:4px solid var(--orange); background:#FFF7F3; border-radius:8px; padding:12px 16px; margin-bottom:14px; }
.diff-unmatched-card h3 { margin:0 0 8px; font-size:14px; color:#9E330B; }
.diff-unmatched-list { list-style:none; padding:0; margin:0; display:grid; gap:6px; font-size:12.5px; }
.diff-unmatched-list li { display:flex; flex-wrap:wrap; gap:8px; align-items:center; }
.diff-fix-summary { background:#F7F5F6; border:1px solid #E5DFE3; border-radius:6px; padding:8px 12px; margin-bottom:10px; font-size:12.5px; display:flex; flex-wrap:wrap; gap:12px; }
.sev { display:inline-block; font-size:11px; padding:2px 7px; border-radius:4px; font-weight:600; white-space:nowrap; }
.sev.CRITICAL { background:#FDE8EA; color:#9E1122; } .sev.HIGH { background:#FFF0E5; color:#B33A0B; }
.sev.MEDIUM { background:#FFF8DC; color:#8A6200; } .sev.LOW { background:#E6F2FF; color:#0052A3; }
.sev.NEGLIGIBLE, .sev.UNKNOWN { background:#EEEEEE; color:#555; }
.bar-wrap { display:flex; height:24px; border-radius:6px; overflow:hidden; margin:10px 0 8px; border:1px solid var(--line); }
.bar-3 { background:var(--aub); min-width:4px; } .bar-2 { background:var(--aub3); min-width:4px; } .bar-1 { background:#B8B8B8; }
.note-box { background:#FFF6E5; border-left:4px solid var(--warn); padding:9px 12px; font-size:13px; margin-top:8px; border-radius:4px; }
.note-box.danger { background:#FDE8EA; border-left-color:var(--crit); color:#7A0B18; }
.explain-box { background:#F3EDF1; border-left:4px solid var(--aub3); padding:10px 14px; font-size:13.5px; margin-bottom:14px; border-radius:4px; }
.controls { display:flex; flex-wrap:wrap; gap:8px; margin-bottom:12px; align-items:center; }
input[type="text"], select { padding:6px 10px; border:1px solid var(--line); border-radius:4px; font-size:13px; font-family:inherit; }
.row-count { margin-left:auto; font-size:12px; color:var(--muted); }
.table-wrap { overflow-x:auto; width:100%; max-width:100%; }
table { width:100%; border-collapse:collapse; font-size:12.5px; table-layout:fixed; }
table.findings-table { min-width:1060px; }
th, td { border-bottom:1px solid #EAEAEA; padding:8px; text-align:left; vertical-align:top; overflow-wrap:anywhere; word-break:break-word; }
table.findings-table th, table.findings-table td { padding:8px 6px; }
th { background:#F2F2F2; position:sticky; top:0; z-index:1; font-weight:600; }
tr.data-row { cursor:pointer; }
tr.data-row:hover { background:#FAF6F8; }
tr.detail-row td { background:#F9F9F9; font-size:12.5px; color:#333; padding:10px 14px; }
.nowrap { white-space:nowrap; }
.wrap-any { overflow-wrap:anywhere; word-break:break-word; }
.mono { font-family:'Ubuntu Mono','SF Mono',monospace; font-size:12px; }
.small { font-size:12px; color:var(--muted); }
.pager { display:flex; gap:8px; align-items:center; justify-content:flex-end; margin-top:12px; font-size:12.5px; }
.pager button, .btn-link { padding:5px 12px; border:1px solid var(--line); background:#fff; border-radius:4px; cursor:pointer; font-family:inherit; font-size:12px; }
.pager button:disabled { opacity:.45; cursor:default; }
.btn-csv { display:inline-block; padding:5px 12px; border:1px solid var(--orange); background:var(--orange); color:#fff; border-radius:4px; text-decoration:none; font-size:12px; font-weight:600; white-space:nowrap; }
.btn-csv:hover { background:#C74415; border-color:#C74415; }
.eng-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(220px,1fr)); gap:12px; }
.eng-card { border:1px solid var(--line); border-radius:8px; padding:12px 14px; background:#FAFAFA; }
.eng-head { display:flex; justify-content:space-between; align-items:center; gap:8px; margin-bottom:8px; }
.eng-title { font-weight:700; color:var(--aub); font-size:14px; }
.eng-stats { display:grid; grid-template-columns:repeat(3,1fr); gap:6px; text-align:center; }
.eng-stat { background:#fff; border:1px solid #EAEAEA; border-radius:6px; padding:6px 4px; }
.eng-stat .n { font-size:18px; font-weight:700; color:var(--aub); line-height:1.2; }
.eng-stat .n.fix { color:var(--ok); }
.eng-stat .n.unfix { color:var(--muted); }
.eng-stat .t { font-size:11px; color:var(--muted); }
.pill-bar { display:flex; flex-wrap:wrap; gap:6px; margin-bottom:10px; align-items:center; }
.pill-btn { padding:5px 12px; border:1px solid var(--line); background:#fff; color:var(--text); border-radius:999px; cursor:pointer; font-family:inherit; font-size:12.5px; font-weight:500; }
.pill-btn:hover { background:#F3EDF1; border-color:var(--aub3); }
.pill-btn.active { background:var(--aub); color:#fff; border-color:var(--aub); font-weight:600; }
.ref-list { margin:0; padding-left:18px; font-size:13px; line-height:1.9; }
.ref-list a { color:var(--aub2); }
footer { max-width:1280px; margin:0 auto; padding:0 18px 28px; font-size:12px; color:var(--muted); }
footer a { color:var(--aub2); }
</style>
</head>
<body>
<header>
  <div class="head-top">
    <div>
      <h1>弱點掃描報告｜ucss-pack</h1>
      <div class="head-sub">報告目錄：<span id="repDir"></span>｜產出時間：<span id="genAt"></span>｜<span id="canonicalMetaHead"></span></div>
      <div class="ver-strip" id="toolVerStrip"></div>
    </div>
    <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
      <a class="btn-csv" href="./findings.csv" download="findings.csv">下載完整清單（CSV）</a>
      <span class="badge-ver">__REPORT_VERSION__ 單檔離線版</span>
    </div>
  </div>
  <nav class="tabs" id="tabNav">
    <button data-tab="overview" class="active">總覽</button>
    <button data-tab="hosts">主機清單</button>
    <button data-tab="tools">工具比較</button>
    <button data-tab="details">核心與漏洞明細</button>
    <button data-tab="diff">與上次比較</button>
  </nav>
</header>
<main>
  <div id="offlineBanner"></div>
  <div id="canonicalBanner"></div>
  <!-- Tab 1: Overview -->
  <section class="panel active" id="tab-overview">
    <div class="card">
      <h2>整體狀態</h2>
      <div class="kpis" id="kpiBox"></div>
      <div id="proSummary" style="margin-bottom:12px;"></div>
      <div id="overviewAlerts"></div>
      <div class="explain-box" style="margin:10px 0 12px;">Ubuntu 套件採用 Canonical 評級，可能與 NVD 分數不同。</div>
      <div class="charts" id="chartsBox"></div>
    </div>
    <div class="card">
      <h2>各工具回報數量對照</h2>
      <div class="eng-grid" id="engCompareBox"></div>
    </div>
    <div class="card">
      <h2>建議先處理的套件</h2>
      <div id="actionSummary" class="small" style="margin:-4px 0 10px;"></div>
      <ul class="action-list" id="actionList"></ul>
    </div>
  </section>

  <!-- Tab 2: Hosts -->
  <section class="panel" id="tab-hosts">
    <div class="card">
      <h2>主機與容器映像清單</h2>
      <div class="controls">
        <input type="text" id="hSearch" placeholder="搜尋名稱、作業系統或核心版本" style="min-width:240px;">
        <select id="hLevel">
          <option value="">全部狀態</option>
          <option value="crit">先處理</option>
          <option value="incomplete">掃描不完整</option>
          <option value="warn">排程處理</option>
          <option value="ok">正常</option>
        </select>
        <button class="btn-link" id="hExpandAll">全部展開</button>
        <button class="btn-link" id="hCollapseAll">全部收合</button>
        <span class="row-count" id="hCount"></span>
      </div>
      <div id="hostList"></div>
    </div>
  </section>

  <!-- Tab 3: Tools -->
  <section class="panel" id="tab-tools">
    <div class="card">
      <h2>本次掃描引擎版本</h2>
      <div class="kpis" id="toolVerBox" style="margin-bottom:0;"></div>
    </div>
    <div class="card">
      <h2>這三套工具掃出來差在哪？</h2>
      <div class="explain-box">
        不同工具查的漏洞庫和判定標準不完全一樣。把結果放在一起比對，主要用來確認兩件事：<strong>① 多套都報的漏洞（作為可信度參考；實際處理順序以「已知遭利用」與 EPSS 風險為準）</strong>，以及 <strong>② 哪台主機出現「單一工具報 0 筆」，避免誤以為沒事</strong>。
      </div>
      <div id="consensusBox"></div>
    </div>
    <div class="card">
      <h2>各引擎資料庫差異說明</h2>
      <div class="eng-grid">
        <div class="eng-card">
          <div class="eng-head"><span class="eng-title">Trivy</span></div>
          <div class="small">以發行版官方標準期公告（如 USN）與語言相依為主，不含未授權之 ESM 延伸修補與 NVD CPE 猜測，誤報最少；Ubuntu 系統套件的最終修補狀態仍以 Canonical 官方資料為準。</div>
        </div>
        <div class="eng-card">
          <div class="eng-head"><span class="eng-title">Grype</span></div>
          <div class="small">涵蓋上游未修補漏洞、NVD CPE 比對、EPSS（30 天內遭利用機率）與 CISA KEV（已知遭利用）情資；檢出筆數通常較多且包含尚無發行版修補的項目，若未執行 Grype 則已知遭利用會標示為「未確認」。</div>
        </div>
        <div class="eng-card">
          <div class="eng-head"><span class="eng-title">OSV-Scanner</span></div>
          <div class="small">採用 Google OSV 開放漏洞庫，擅長 Python、Node.js、Go 等程式語言相依套件與開源生態系之精準比對。</div>
        </div>
      </div>
    </div>
    <div class="card">
      <h2>各主機引擎執行狀態</h2>
      <div id="hostEngStatusBox"></div>
    </div>
    <div class="card">
      <h2>可能漏報的主機</h2>
      <div id="blindspotBox"></div>
    </div>
    <div class="card">
      <h2>官方公告與工具說明</h2>
      <ul class="ref-list">
        <li>Canonical 公告：<a href="https://canonical.com/blog/canonical-launches-the-ubuntu-certified-security-scanner-program" target="_blank" rel="noopener">Ubuntu Certified Security Scanner Program</a></li>
        <li>Trivy：<a href="https://trivy.dev/" target="_blank" rel="noopener">trivy.dev</a>（<a href="https://github.com/aquasecurity/trivy" target="_blank" rel="noopener">GitHub</a>）— OS、容器與相依檔快掃</li>
        <li>Syft + Grype：<a href="https://github.com/anchore/syft" target="_blank" rel="noopener">Syft</a> / <a href="https://github.com/anchore/grype" target="_blank" rel="noopener">Grype</a> — 產出標準 SBOM、支援 EPSS 與 OpenVEX</li>
        <li>OSV-Scanner：<a href="https://google.github.io/osv-scanner/" target="_blank" rel="noopener">官方文件</a>（<a href="https://github.com/google/osv-scanner" target="_blank" rel="noopener">GitHub</a>）— Python、Node 等相依套件掃描與修復建議</li>
      </ul>
    </div>
  </section>

  <!-- Tab 4: Details -->
  <section class="panel" id="tab-details">
    <div class="card">
      <h2>核心模組查詢（lsmod）</h2>
      <div class="controls" style="margin-bottom:6px;">
        <input type="text" id="modSearch" placeholder="輸入模組名稱（如 ext4、nf_tables）" style="flex:1;min-width:260px;max-width:460px;">
      </div>
      <div id="modResult" class="small"></div>
    </div>
    <div class="card">
      <h2>漏洞明細（點任一列可看說明）</h2>
      <div class="explain-box" style="margin:0 0 12px;">Ubuntu 套件採用 Canonical 評級，可能與 NVD 分數不同。</div>
      <div id="rejectedSummaryNote" class="small" style="margin:-4px 0 10px;"></div>
      <div class="pill-bar" id="engFilterBar" role="group" aria-label="依掃描工具篩選">
        <span class="small">掃描工具：</span>
        <button type="button" class="pill-btn active" data-eng="all">全部</button>
        <button type="button" class="pill-btn" data-eng="trivy">Trivy</button>
        <button type="button" class="pill-btn" data-eng="grype">Grype</button>
        <button type="button" class="pill-btn" data-eng="osv">OSV</button>
        <button type="button" class="pill-btn" data-eng="consensus3">三工具共識</button>
      </div>
      <div class="controls">
        <input type="text" id="q" placeholder="搜尋 CVE、套件或說明" style="min-width:210px;">
        <select id="fTarget"><option value="">全部主機</option></select>
        <select id="fSev">
          <option value="">全部嚴重度</option>
          <option value="CRITICAL">CRITICAL</option>
          <option value="HIGH">HIGH</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="LOW">LOW</option>
        </select>
        <select id="fEng">
          <option value="0">全部工具數</option>
          <option value="2">2 套以上共報</option>
          <option value="3">3 套都報</option>
        </select>
        <select id="fFixStatus">
          <option value="active">待處理（不含官方判定已修補／已撤銷）</option>
          <option value="all">全部修補狀態（含已修補與已撤銷）</option>
          <option value="available">一般更新可修</option>
          <option value="pro">需 Ubuntu Pro</option>
          <option value="none">目前沒有修補</option>
          <option value="unknown">未確認</option>
          <option value="not_affected">官方判定已修補</option>
          <option value="rejected">已撤銷 CVE（不計入待處理）</option>
        </select>
        <select id="fKev">
          <option value="">全部（已知遭利用）</option>
          <option value="yes">僅顯示已知遭利用</option>
          <option value="no">排除已知遭利用</option>
          <option value="unchecked">未確認（未執行 Grype）</option>
        </select>
        <label class="small"><input type="checkbox" id="fFixed"> 只看可修補</label>
        <label class="small"><input type="checkbox" id="fExc"> 顯示已接受例外</label>
        <a class="btn-csv" href="./findings.csv" download="findings.csv">下載完整清單（CSV）</a>
        <span class="row-count" id="rowCount"></span>
      </div>
      <div id="embedTruncNotice" class="note-box" style="display:none;margin-bottom:10px;"></div>
      <div class="table-wrap">
        <table class="findings-table">
          <colgroup>
            <col style="width:10%"><col style="width:15%"><col style="width:19%">
            <col style="width:18%"><col style="width:9%"><col style="width:9%"><col style="width:11%"><col style="width:9%">
          </colgroup>
          <thead>
            <tr>
              <th>主機</th><th>CVE／編號</th><th>套件與目前版本</th><th>修補版本</th>
              <th>嚴重度</th><th>已知遭利用</th><th>可信度（工具）</th>
              <th title="EPSS 為 30 天內被利用機率，Risk 為 Grype 風險分數">EPSS／Risk</th>
            </tr>
          </thead>
          <tbody id="tbody"></tbody>
        </table>
      </div>
      <div class="pager">
        <button id="prevPage">上一頁</button>
        <span id="pageInfo"></span>
        <button id="nextPage">下一頁</button>
      </div>
    </div>
  </section>

  <!-- Tab 5: Per-host Diff -->
  <section class="panel" id="tab-diff">
    <div class="card">
      <h2>與上次掃描比較（依相同主機識別碼逐台配對）</h2>
      <div class="controls">
        <label class="small" for="diffSelect">比較基準：</label>
        <select id="diffSelect" style="min-width:240px;">
          <option value="">預設（自動配對各主機最近一次紀錄）</option>
        </select>
        <label class="small" for="diffEng">工具篩選：</label>
        <select id="diffEng">
          <option value="">全部</option>
          <option value="trivy">Trivy</option>
          <option value="grype">Grype</option>
          <option value="osv">OSV</option>
        </select>
        <label class="small" for="diffFile">或載入基準 summary.json：</label>
        <input type="file" id="diffFile" accept=".json,application/json">
        <button class="btn-link" id="diffReset" type="button">重設為預設</button>
      </div>
      <div class="controls" id="diffCurWrap" style="display:none;margin-top:-4px;">
        <label class="small" for="diffCurFile">載入本次 summary.json（僅 file:// 離線跨檔比較需要）：</label>
        <input type="file" id="diffCurFile" accept=".json,application/json">
      </div>
      <div id="diffStatus" class="small" style="margin-bottom:10px;"></div>
      <div id="diffBox"></div>
    </div>
  </section>
</main>
<footer>
  ucss-pack __REPORT_VERSION__｜相關參考：<a href="https://canonical.com/blog/canonical-launches-the-ubuntu-certified-security-scanner-program" target="_blank" rel="noopener">Canonical Certified Security Scanner Program</a>
</footer>
<script>
const DATA = __PAYLOAD__;
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
document.getElementById('genAt').textContent = DATA.generated_at;
document.getElementById('repDir').textContent = DATA.report_dir;

document.getElementById('offlineBanner').innerHTML = (DATA.offline_notice || [])
  .map(m => `<div class="note-box">${esc(m)}</div>`).join('');

const ubMeta = (DATA.db_metadata && (DATA.db_metadata.ubuntu || (DATA.db_metadata.engines && DATA.db_metadata.engines.ubuntu))) || null;
const ubHeadEl = document.getElementById('canonicalMetaHead');
const ubBannerEl = document.getElementById('canonicalBanner');
if (ubMeta) {
  const uStatus = ubMeta.status || (ubMeta.present ? 'ok' : 'missing');
  const uDate = ubMeta.data_date || ubMeta.updated_date || '';
  const uAge = ubMeta.age_days;
  const uErr = ubMeta.error || '';
  if (uStatus === 'corrupted') {
    ubHeadEl.textContent = `Canonical 官方資料：索引損壞${uDate ? `（原日期 ${uDate}）` : ''}`;
    ubBannerEl.innerHTML = `<div class="note-box danger" style="margin:0 0 16px;">⚠ <strong>Canonical 官方漏洞索引損壞</strong>（${esc(uErr || 'sqlite3.DatabaseError')}）：查詢過程中偵測到索引異常，為避免誤判，本次所有 Ubuntu 系統套件已一律改判為「未確認（unknown）」。請重新執行索引更新後再次產報。</div>`;
  } else if (uStatus === 'missing' || !ubMeta.present) {
    ubHeadEl.textContent = 'Canonical 官方資料：未建立（缺少索引）';
    ubBannerEl.innerHTML = `<div class="note-box danger" style="margin:0 0 16px;">⚠ <strong>缺少 Canonical 官方漏洞索引</strong>（status.sqlite 不存在或為空）：Ubuntu 系統套件無法對照官方修補狀態，已標記為「未確認（unknown）」。請先執行 <code>./scanpack.sh update</code> 建立官方索引。</div>`;
  } else if (uStatus === 'stale' || (typeof uAge === 'number' && uAge > 7)) {
    ubHeadEl.textContent = `Canonical 官方資料：${uDate || '未知'}（已過期 ${uAge ?? '>7'} 天）`;
    ubBannerEl.innerHTML = `<div class="note-box" style="margin:0 0 16px;">⚠ <strong>Canonical 官方資料已過期</strong>：目前索引資料日期為 <strong>${esc(uDate || '未知')}</strong>（距今 ${esc(String(uAge ?? '>7'))} 天，已超過 7 天），修補狀態可能不是最新，建議更新官方索引後重新產報。</div>`;
  } else {
    ubHeadEl.textContent = `Canonical 官方資料：${uDate || '已載入'}`;
    ubBannerEl.innerHTML = '';
  }
} else {
  ubHeadEl.textContent = 'Canonical 官方資料：未提供';
  ubBannerEl.innerHTML = '';
}

const tv = DATA.tool_versions || {};
const TV_META = [
  ['trivy', 'Trivy'],
  ['syft', 'Syft'],
  ['grype', 'Grype'],
  ['osv', 'OSV-Scanner'],
];
document.getElementById('toolVerStrip').innerHTML = TV_META
  .filter(([key]) => tv[key])
  .map(([key, label]) => `<span class="ver-pill">${esc(label)}: ${esc(tv[key])}</span>`)
  .join('');
document.getElementById('toolVerBox').innerHTML = TV_META.map(([key, label]) => {
  const v = tv[key] || '未提供';
  return `<div class="kpi"><div class="val" style="font-size:18px;">${esc(v)}</div><div class="lbl">${esc(label)}</div></div>`;
}).join('');

document.querySelectorAll('#tabNav button').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('#tabNav button').forEach(b => b.classList.remove('active'));
    document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
    btn.classList.add('active');
    document.getElementById('tab-' + btn.dataset.tab).classList.add('active');
  });
});

function donutCard(title, segments) {
  const total = segments.reduce((a, s) => a + s.value, 0) || 1;
  const r = 42, c = 2 * Math.PI * r;
  let offset = 0;
  const arcs = segments.filter(s => s.value > 0).map(s => {
    const len = (s.value / total) * c;
    const svg = `<circle cx="56" cy="56" r="${r}" fill="none" stroke="${s.color}" stroke-width="18" stroke-dasharray="${len} ${c}" stroke-dashoffset="${-offset}"/>`;
    offset += len;
    return svg;
  }).join('');
  const legend = segments.map(s => {
    const pct = ((s.value / total) * 100).toFixed(1);
    return `<div><span class="dot" style="background:${s.color}"></span>${esc(s.label)}：<strong>${s.value}</strong>（${pct}%）</div>`;
  }).join('');
  return `<div class="chart-box">
    <svg width="112" height="112" viewBox="0 0 112 112" style="flex-shrink:0;transform:rotate(-90deg)">
      <circle cx="56" cy="56" r="${r}" fill="none" stroke="#EAEAEA" stroke-width="18"/>${arcs}
    </svg>
    <div class="chart-legend"><div style="font-weight:600;margin-bottom:4px;color:#2C001E">${esc(title)}</div>${legend}</div>
  </div>`;
}

const k = DATA.kpis;
let kpiKevDisplay = Number(k.kev_total || 0);
let kpiKevCls = kpiKevDisplay > 0 ? 'crit' : 'ok';
let kpiKevSub = '';
{
  const _totalTgts = Number((k.total_targets ?? k.target_count ?? (DATA.target_cards || []).length) || 0);
  const _kevUnchk = Number(
    (k.kev_unchecked_targets ?? (DATA.target_cards || []).filter(t => t.kev_checked === false).length) || 0
  );
  if (_totalTgts > 0 && _kevUnchk >= _totalTgts) {
    kpiKevDisplay = '未確認';
    kpiKevCls = 'warn';
    kpiKevSub = '未執行 Grype，無法確認';
  } else if (_kevUnchk > 0) {
    kpiKevCls = kpiKevDisplay > 0 ? 'crit' : 'warn';
    kpiKevSub = `另有 ${_kevUnchk} 台未檢查`;
  }
}
document.getElementById('proSummary').textContent = DATA.pro_summary || '';
document.getElementById('kpiBox').innerHTML = [
  ['已知遭利用', kpiKevDisplay, kpiKevCls, kpiKevSub],
  ['一般更新可修', k.fix_available || 0, ''],
  ['需 Ubuntu Pro', k.fix_pro || 0, (k.fix_pro || 0) > 0 ? 'warn' : ''],
  ['未確認', k.fix_unknown || 0, (k.fix_unknown || 0) > 0 ? 'warn' : ''],
  ['高危且可修補', k.high_fixable, k.high_fixable > 0 ? 'crit' : 'ok'],
  ['受檢主機／映像', k.target_count, ''],
  ['官方判定已修補', k.not_affected || 0, 'ok'],
  ['已撤銷 CVE', k.rejected_cves || 0, '', '不計入待處理'],
  ['掃描不完整', k.incomplete_targets || 0, (k.incomplete_targets || 0) > 0 ? 'warn' : ''],
  ['待重開機', k.reboot_required, k.reboot_required > 0 ? 'warn' : ''],
  ['已過支援（EOL）', k.eol_targets, k.eol_targets > 0 ? 'warn' : ''],
  ['三套都報（可信度）', k.consensus_3, ''],
  ['已接受例外', k.excepted_count, ''],
  ['到期例外', k.expired_exceptions || 0, (k.expired_exceptions || 0) > 0 ? 'warn' : ''],
].map(([l,v,cls,sub]) => `<div class="kpi ${cls}"><div class="val">${esc(v)}</div><div class="lbl">${esc(l)}</div>${sub ? `<div class="sub">${esc(sub)}</div>` : ''}</div>`).join('');

const ovAlerts = [];
if ((k.kev_total || 0) > 0) {
  ovAlerts.push(`目前共有 ${k.kev_total} 筆已知遭利用（KEV）待處理漏洞，請優先處置。`);
}
if ((k.incomplete_targets || 0) > 0) {
  ovAlerts.push(`目前有 ${k.incomplete_targets} 台主機掃描不完整（引擎異常、缺少官方索引或高危狀態未確認），請見「主機清單」與「工具比較」。`);
}
const uncheckedGrypeHosts = (DATA.target_cards || []).filter(t => t.kev_checked === false).map(t => t.name);
if (uncheckedGrypeHosts.length > 0) {
  ovAlerts.push(`以下主機未執行 Grype（${uncheckedGrypeHosts.join('、')}），已知遭利用（KEV）標示為「未確認」。`);
}
if ((k.expired_exceptions || 0) > 0) {
  ovAlerts.push(`目前有 ${k.expired_exceptions} 筆漏洞命中「已到期」的例外規則，已失效並重新列入待處理清單。`);
}
(DATA.exception_warnings || []).forEach(w => ovAlerts.push(w));
document.getElementById('overviewAlerts').innerHTML = ovAlerts.length
  ? `<div style="margin-bottom:12px;">${ovAlerts.map(m => `<div class="note-box">⚠ ${esc(m)}</div>`).join('')}</div>`
  : '';

const sc = DATA.sev_counts || {};
const hh = DATA.host_health || {};
document.getElementById('chartsBox').innerHTML = [
  donutCard('主機狀態', [
    { label: '先處理', value: hh.crit || 0, color: '#C7162B' },
    { label: '掃描不完整', value: hh.incomplete || 0, color: '#D46010' },
    { label: '排程處理', value: hh.warn || 0, color: '#D49A00' },
    { label: '正常', value: hh.ok || 0, color: '#0E8420' },
  ]),
  donutCard('嚴重度比例', [
    { label: 'CRITICAL', value: sc.CRITICAL || 0, color: '#C7162B' },
    { label: 'HIGH', value: sc.HIGH || 0, color: '#E95420' },
    { label: 'MEDIUM', value: sc.MEDIUM || 0, color: '#D49A00' },
    { label: 'LOW／其他', value: (sc.LOW || 0) + (sc.NEGLIGIBLE || 0) + (sc.UNKNOWN || 0), color: '#8C8C8C' },
  ]),
  donutCard('修補狀態分類', [
    { label: '一般更新可修', value: k.fix_available || 0, color: '#0E8420' },
    { label: '需 Ubuntu Pro', value: k.fix_pro || 0, color: '#E95420' },
    { label: '目前沒有修補', value: k.fix_none || 0, color: '#666666' },
    { label: '未確認', value: k.fix_unknown || 0, color: '#D49A00' },
  ]),
].join('');

const ENG_STATUS_TEXT = {
  ok: '正常',
  failed: '失敗',
  skipped: '略過',
  not_selected: '未執行',
  no_record: '無執行紀錄',
};

const engReasonText = r => (r === 'killed_137' || r === 'exit_137') ? '被系統中斷，可能是記憶體不足' : r;

function fmtEngAggregateLabel(stCounts) {
  const counts = stCounts || {};
  const okN = counts.ok || 0;
  if (okN > 0) return null;
  for (const st of ['failed', 'skipped', 'no_record', 'not_selected']) {
    if ((counts[st] || 0) > 0) return ENG_STATUS_TEXT[st] || st;
  }
  return '無執行紀錄';
}

const eb = DATA.engine_breakdown || {};
document.getElementById('engCompareBox').innerHTML = [
  ['trivy', 'Trivy'],
  ['grype', 'Grype'],
  ['osv', 'OSV-Scanner'],
].map(([key, label]) => {
  const st = eb[key] || { total: 0, fixable: 0, unfixable: 0, raw_total: (DATA.engine_counts || {})[key] || 0, status_counts: {} };
  const scMap = st.status_counts || {};
  const ver = tv[key] ? `<span class="small mono">${esc(tv[key])}</span>` : '';
  const nonOkTags = ['failed', 'skipped', 'not_selected', 'no_record']
    .filter(s => (scMap[s] || 0) > 0)
    .map(s => `${ENG_STATUS_TEXT[s]} ${scMap[s]} 台`)
    .join('｜');
  const aggFallback = DATA.target_cards.length ? fmtEngAggregateLabel(scMap) : null;
  const statsHtml = aggFallback
    ? `<div class="eng-stats">
        <div class="eng-stat" style="grid-column:1/-1;"><div class="n" style="font-size:15px;">${esc(aggFallback)}</div><div class="t">無成功掃描紀錄</div></div>
      </div>`
    : `<div class="eng-stats">
        <div class="eng-stat"><div class="n">${st.total || 0}</div><div class="t">總計</div></div>
        <div class="eng-stat"><div class="n fix">${st.fixable || 0}</div><div class="t">可修補</div></div>
        <div class="eng-stat"><div class="n unfix">${st.unfixable || 0}</div><div class="t">無修補／未確認</div></div>
      </div>`;
  return `<div class="eng-card">
    <div class="eng-head"><span class="eng-title">${esc(label)}</span>${ver}</div>
    ${statsHtml}
    <div class="small" style="margin-top:6px;">原始掃描筆數：${aggFallback ? esc(aggFallback) : (st.raw_total || 0)}${nonOkTags ? `｜${esc(nonOkTags)}` : ''}</div>
  </div>`;
}).join('');

const recTotal = Number(DATA.recommendations_total ?? k.recommendations_total ?? DATA.top_actions.length ?? 0);
const recShown = Number(DATA.recommendations_shown ?? k.recommendations_shown ?? DATA.top_actions.length ?? 0);
const actionSummaryEl = document.getElementById('actionSummary');
if (actionSummaryEl) {
  if (recTotal > recShown) {
    actionSummaryEl.textContent = `顯示 ${recShown}／共 ${recTotal} 組可處理項目，其餘請看 CSV`;
  } else if (recTotal > 0) {
    actionSummaryEl.textContent = `顯示 ${recShown}／共 ${recTotal} 組可處理項目`;
  } else {
    actionSummaryEl.textContent = '';
  }
}

document.getElementById('actionList').innerHTML = DATA.top_actions.length
  ? DATA.top_actions.map((a,i) => {
      const actionDesc = a.action_text
        ? esc(a.action_text)
        : `升級 <span class="mono">${esc(a.package)}</span> <span class="mono">${esc(a.from_ver)} → ${esc(a.to_ver)}</span>`;
      const badges = [
        a.has_kev ? `<span class="pill crit">已知遭利用 ${a.kev_count || 1}</span>` : '',
        a.needs_pro ? '<span class="pill eol-alert">需 Ubuntu Pro</span>' : '',
        a.cross_major ? '<span class="pill warn">跨主版本</span>' : '',
      ].filter(Boolean).join(' ');
      return `<li>
        <div><strong>#${i+1} ${esc(a.target)}</strong>　${actionDesc} ${badges}
        ${a.from_ver ? `<span class="small mono">（目前：${esc(a.from_ver)}）</span>` : ''}
        <div class="small">涵蓋 ${a.cves.map(esc).join('、')}${a.count > a.cves.length ? `…等 ${a.count} 筆` : ''}</div></div>
        <span class="pill eng">涵蓋 ${a.count} 筆${a.high_fixable ? `（高危可修 ${a.high_fixable}）` : ''}｜可信度 ${a.max_eng}/3 工具</span>
      </li>`;
    }).join('')
  : '<li>目前沒有需要優先處理的建議項目。</li>';

function renderHosts() {
  const q = document.getElementById('hSearch').value.trim().toLowerCase();
  const lv = document.getElementById('hLevel').value;
  const LAMP_RANK = { crit: 0, incomplete: 1, warn: 2, ok: 3 };
  const list = DATA.target_cards.filter(t => {
    if (lv && t.level !== lv) return false;
    const hay = [t.name, t.os_pretty, t.kernel_running, t.owner, t.host_addr, t.host_notes].filter(Boolean).join(' ').toLowerCase();
    if (q && !hay.includes(q)) return false;
    return true;
  }).sort((a, b) => {
    const dLv = (LAMP_RANK[a.level] ?? 9) - (LAMP_RANK[b.level] ?? 9);
    if (dLv !== 0) return dLv;
    const dKev = (b.kev_count || 0) - (a.kev_count || 0);
    if (dKev !== 0) return dKev;
    const dHi = (b.high_fixable || 0) - (a.high_fixable || 0);
    if (dHi !== 0) return dHi;
    const dFix = (b.fixable_total || 0) - (a.fixable_total || 0);
    if (dFix !== 0) return dFix;
    return String(a.name || '').localeCompare(String(b.name || ''));
  });
  document.getElementById('hCount').textContent = `顯示 ${list.length}／${DATA.target_cards.length} 台`;
  document.getElementById('hostList').innerHTML = list.map((t, idx) => {
    const hc = (DATA.host_engine_counts && DATA.host_engine_counts[t.name]) || {};
    const est = t.engine_statuses || ((DATA.target_engines && DATA.target_engines[t.name] && DATA.target_engines[t.name].engines) || {});
    const hT = hc.trivy || { total: t.trivy || 0, fixable: 0, unfixable: 0, status: (est.trivy && est.trivy.status) || 'ok', reason: (est.trivy && est.trivy.reason) || '' };
    const hG = hc.grype || { total: t.grype || 0, fixable: 0, unfixable: 0, status: (est.grype && est.grype.status) || 'ok', reason: (est.grype && est.grype.reason) || '' };
    const hO = hc.osv || { total: t.osv || 0, fixable: 0, unfixable: 0, status: (est.osv && est.osv.status) || 'ok', reason: (est.osv && est.osv.reason) || '' };
    const hS = est.syft || { status: 'ok', reason: '' };
    const fmtSum = engObj => {
      const st = engObj.status || 'ok';
      if (st === 'ok') return `<strong>${engObj.total}</strong>`;
      const pillCls = st === 'not_selected' ? 'exc' : 'incomplete';
      return `<span class="pill ${pillCls}">${esc(ENG_STATUS_TEXT[st] || st)}</span>`;
    };
    const fmtDetail = engObj => {
      const st = engObj.status || 'ok';
      if (st === 'ok') return `總計 ${engObj.total}（可修 ${engObj.fixable}／無修 ${engObj.unfixable}）`;
      const txt = ENG_STATUS_TEXT[st] || st;
      return `<strong>${esc(txt)}</strong>${engObj.reason ? `（${esc(engReasonText(engObj.reason))}）` : ''}`;
    };
    const addrStr = t.host_addr ? (t.host_port ? `${t.host_addr}:${t.host_port}` : t.host_addr) : '';
    const hasMeta = Boolean(t.owner || addrStr || t.host_notes);
    const pillCls = t.level === 'eol' ? 'eol-alert' : t.level;
    return `
    <details class="host-acc ${t.level}" ${list.length <= 4 && idx === 0 ? 'open' : ''}>
      <summary>
        <div>
          <strong>${esc(t.name)}</strong>
          <span class="small" style="margin-left:8px;">${esc(t.os_pretty)}</span>
          ${t.owner ? `<span class="small" style="margin-left:8px;">負責人：<strong>${esc(t.owner)}</strong></span>` : ''}
          ${addrStr ? `<span class="mono small" style="margin-left:8px;color:var(--muted);">${esc(addrStr)}</span>` : ''}
          ${t.kev_count ? `<span class="pill crit" style="margin-left:6px;">已知遭利用 ${t.kev_count}</span>` : ''}
          ${t.kev_checked === false ? '<span class="pill warn" style="margin-left:6px;">未檢查是否已知遭利用</span>' : ''}
          ${t.eol ? '<span class="pill eol" style="margin-left:6px;">已過支援 EOL</span>' : ''}
          ${t.reboot_required ? '<span class="pill warn" style="margin-left:6px;">待重開機</span>' : ''}
          ${t.kernel_unknown ? '<span class="pill warn" style="margin-left:6px;">無法判斷執行中核心</span>' : ''}
          ${t.scan_incomplete && t.level !== 'incomplete' ? '<span class="pill incomplete" style="margin-left:6px;">掃描不完整</span>' : ''}
        </div>
        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
          <span class="small">Trivy ${fmtSum(hT)}｜Grype ${fmtSum(hG)}｜OSV ${fmtSum(hO)}</span>
          <span class="small">高危可修 <strong>${t.high_fixable}</strong>／總數 ${t.active_total}</span>
          <span class="pill ${pillCls}">${esc(t.label)}</span>
        </div>
      </summary>
      <div class="host-body">
        <div class="kv"><b>識別碼（雜湊）</b><span class="mono">${esc(t.target_uid)}</span></div>
        <div class="kv"><b>採集方式</b>${esc(t.kind_label)}</div>
        <div class="kv"><b>負責人</b>${t.owner ? esc(t.owner) : '<span class="small">未指定</span>'}</div>
        ${addrStr ? `<div class="kv"><b>主機位址</b><span class="mono">${esc(addrStr)}</span></div>` : ''}
        <div class="kv"><b>執行中核心</b><span class="mono">${esc(t.kernel_running)}</span>${t.kernel_unknown ? ' <span class="pill warn">無法判斷執行中核心</span>' : ''}</div>
        <div class="kv"><b>待重開機</b>${t.reboot_required ? `<strong style="color:#C7162B">是</strong>${(t.reboot_pkgs && t.reboot_pkgs.length) ? ` <span class="mono small">(${esc(t.reboot_pkgs.join(', '))})</span>` : ''}` : '否'}</div>
        <div class="kv"><b>Livepatch</b>${esc(t.livepatch)}</div>
        <div class="kv"><b>Ubuntu Pro</b>${esc(t.pro_text)}${t.pro_text === '不適用' ? '' : `（需 Ubuntu Pro ${t.pro_needed || 0} 筆）`}</div>
        <div class="kv"><b>已記錄套件數</b>${t.pkg_count}</div>
        <div class="kv"><b>已載入模組數</b>${t.module_count}</div>
        <div class="kv"><b>Trivy</b>${fmtDetail(hT)}</div>
        <div class="kv"><b>Syft (SBOM)</b>${hS.status === 'ok' ? '正常' : `<strong>${esc(ENG_STATUS_TEXT[hS.status] || hS.status)}</strong>${hS.reason ? `（${esc(engReasonText(hS.reason))}）` : ''}`}</div>
        <div class="kv"><b>Grype</b>${fmtDetail(hG)}</div>
        <div class="kv"><b>OSV-Scanner</b>${fmtDetail(hO)}</div>
        ${t.kev_checked === false ? '<div class="kv"><b>已知遭利用檢查</b><span class="pill warn">未檢查是否已知遭利用</span></div>' : ''}
        ${t.high_none_note ? `<div class="kv"><b>高危無修補提醒</b><span>${esc(t.high_none_note)}</span></div>` : ''}
        ${((t.other_kernels && t.other_kernels.length) || t.other_kernel_count) ? `<div class="kv" style="grid-column:1/-1;"><b>${t.is_container ? '容器內核心套件（容器使用主機核心）' : '其他已安裝核心'}</b><span class="mono wrap-any">${esc((t.other_kernels || []).join(', ') || '無')}</span>（已排除不計入待處理：${t.other_kernel_count || 0} 筆）</div>` : ''}
        ${hasMeta && t.host_notes ? `<div class="kv" style="grid-column:1/-1;"><b>備註</b>${esc(t.host_notes)}</div>` : ''}
        ${t.image_id ? `<div class="kv" style="grid-column:1/-1;"><b>Image ID 指紋</b><span class="mono wrap-any">${esc(t.image_id)}</span></div>` : ''}
        ${t.eol_note ? `<div class="kv" style="grid-column:1/-1;"><b>支援狀態</b>${esc(t.eol_note)}</div>` : ''}
        ${(t.fix_note || t.is_ubuntu === false) ? `<div class="kv" style="grid-column:1/-1;"><b>修補判定說明</b>${esc(t.fix_note || 'Canonical 官方資料只涵蓋 Ubuntu，此主機的修補狀態以掃描引擎結果為準')}</div>` : ''}
      </div>
    </details>`;
  }).join('');
}
document.getElementById('hSearch').addEventListener('input', renderHosts);
document.getElementById('hLevel').addEventListener('input', renderHosts);
document.getElementById('hExpandAll').addEventListener('click', () => document.querySelectorAll('#hostList details').forEach(d => d.open = true));
document.getElementById('hCollapseAll').addEventListener('click', () => document.querySelectorAll('#hostList details').forEach(d => d.open = false));
renderHosts();

const tot = Math.max(1, k.consensus_3 + k.consensus_2 + k.single_1);
const p3 = (k.consensus_3 * 100 / tot).toFixed(1), p2 = (k.consensus_2 * 100 / tot).toFixed(1), p1 = (k.single_1 * 100 / tot).toFixed(1);
document.getElementById('consensusBox').innerHTML = `
  <div class="small">各工具原始總筆數：Trivy <strong>${DATA.engine_counts.trivy || 0}</strong>｜Grype <strong>${DATA.engine_counts.grype || 0}</strong>｜OSV-Scanner <strong>${DATA.engine_counts.osv || 0}</strong></div>
  <div class="bar-wrap"><div class="bar-3" style="width:${p3}%"></div><div class="bar-2" style="width:${p2}%"></div><div class="bar-1" style="width:${p1}%"></div></div>
  <div class="small" style="display:flex;gap:16px;flex-wrap:wrap;">
    <span><span class="dot" style="background:#2C001E"></span>3 套都報：<strong>${k.consensus_3}</strong>（${p3}%）</span>
    <span><span class="dot" style="background:#772953"></span>2 套共報：<strong>${k.consensus_2}</strong>（${p2}%）</span>
    <span><span class="dot" style="background:#B8B8B8"></span>只有 1 套報：<strong>${k.single_1}</strong>（${p1}%）</span>
  </div>`;
document.getElementById('blindspotBox').innerHTML = DATA.blindspots.length
  ? DATA.blindspots.map(b => `<div class="note-box">⚠ ${esc(b)}</div>`).join('')
  : '<div class="small">目前沒有出現引擎失敗或單一工具報 0 筆、其他工具卻找到漏洞的情況。</div>';

function fmtHostEngCell(stObj, countVal) {
  const st = (stObj && stObj.status) || 'no_record';
  if (st === 'ok') {
    return countVal === null
      ? '<span class="pill ok">正常</span>'
      : `<span class="pill ok">正常</span> <span class="small">${countVal} 筆</span>`;
  }
  const pillCls = st === 'not_selected' ? 'exc' : (st === 'failed' ? 'crit' : 'incomplete');
  const txt = ENG_STATUS_TEXT[st] || st;
  const rsn = stObj && stObj.reason ? ` <span class="small">(${esc(engReasonText(stObj.reason))})</span>` : '';
  return `<span class="pill ${pillCls}">${esc(txt)}</span>${rsn}`;
}

document.getElementById('hostEngStatusBox').innerHTML = DATA.target_cards.length
  ? `<div style="overflow-x:auto;"><table>
      <thead><tr><th>主機</th><th>Trivy</th><th>Syft (SBOM)</th><th>Grype</th><th>OSV-Scanner</th></tr></thead>
      <tbody>${DATA.target_cards.map(t => {
        const te = (DATA.target_engines && DATA.target_engines[t.name] && DATA.target_engines[t.name].engines) || t.engine_statuses || {};
        const hc = (DATA.host_engine_counts && DATA.host_engine_counts[t.name]) || {};
        const tCnt = (hc.trivy && hc.trivy.total) ?? t.trivy ?? 0;
        const gCnt = (hc.grype && hc.grype.total) ?? t.grype ?? 0;
        const oCnt = (hc.osv && hc.osv.total) ?? t.osv ?? 0;
        return `<tr>
          <td><strong>${esc(t.name)}</strong></td>
          <td>${fmtHostEngCell(te.trivy, tCnt)}</td>
          <td>${fmtHostEngCell(te.syft, null)}</td>
          <td>${fmtHostEngCell(te.grype, gCnt)}</td>
          <td>${fmtHostEngCell(te.osv, oCnt)}</td>
        </tr>`;
      }).join('')}</tbody>
    </table></div>`
  : '<div class="small">尚無主機資料。</div>';

function renderModSearch() {
  const q = document.getElementById('modSearch').value.trim().toLowerCase();
  const box = document.getElementById('modResult');
  if (!q) { box.textContent = '輸入關鍵字即可查出哪些主機有載入該核心模組。'; return; }
  const hits = DATA.target_cards.map(t => [t.name, (t.modules || []).filter(m => m.toLowerCase().includes(q))]).filter(([,ms]) => ms.length);
  box.innerHTML = hits.length
    ? hits.map(([n,ms]) => `<div><strong>${esc(n)}</strong>：<span class="mono">${ms.map(esc).join(', ')}</span></div>`).join('')
    : '沒有主機載入符合的模組（容器映像不含 lsmod 清單）。';
}
document.getElementById('modSearch').addEventListener('input', renderModSearch);
renderModSearch();

const FIX_STATUS_TEXT = {
  available: '一般更新可修',
  pro: '需 Ubuntu Pro',
  none: '目前沒有修補',
  unknown: '未確認',
  not_affected: '官方判定已修補',
  rejected: '已撤銷 CVE（不計入待處理）',
};
const FIX_SOURCE_TEXT = {
  canonical_osv: 'Canonical 官方',
  ubuntu_db_missing: '無官方索引',
  ubuntu_db_corrupted: '官方索引損壞',
  ubuntu_version_unknown: '版本未確認',
  engine: '依引擎回報',
  osv_rejected: 'OSV 已撤銷',
};
function fmtFixCell(r) {
  if (r.is_rejected || r.fix_status === 'rejected') {
    return '<span class="pill exc">已撤銷 CVE</span><div class="small">OSV 已撤銷（不計入待處理）</div>';
  }
  const fs = r.fix_status || (r.fixed ? 'available' : 'unknown');
  const fsTxt = FIX_STATUS_TEXT[fs] || fs;
  const srcTxt = FIX_SOURCE_TEXT[r.fix_source] || r.fix_source || '';
  const pillCls = fs === 'available' ? 'ok' : (fs === 'pro' ? 'eol-alert' : (fs === 'not_affected' ? 'ok' : (fs === 'none' ? 'exc' : 'warn')));
  const verLine = r.fixed_version ? `<div class="mono wrap-any" style="margin-top:2px;">${esc(r.fixed_version)}</div>` : '';
  const crossLine = r.cross_major ? `<div class="small" style="color:var(--warn);margin-top:2px;">${esc(r.cross_major_note || '跨主版本，請先測試相容性')}</div>` : '';
  const srcLine = srcTxt ? `<div class="small">${esc(srcTxt)}</div>` : '';
  const noteTxt = r.fix_note || '';
  const noteLine = noteTxt ? `<div class="small" style="margin-top:2px;">${esc(noteTxt)}</div>` : '';
  const titleAttr = noteTxt ? ` title="${esc(noteTxt)}"` : '';
  return `<span class="pill ${pillCls}"${titleAttr}>${esc(fsTxt)}</span>${verLine}${crossLine}${srcLine}${noteLine}`;
}
function fmtKevCell(r) {
  if (r.kev_checked === false) return '<span class="pill warn">未確認</span>';
  if (r.kev) return '<span class="pill crit">已知遭利用</span>';
  return '<span class="small">否</span>';
}
const SEV_SOURCE_TEXT = {
  canonical: 'Canonical',
  grype: 'Grype',
  trivy: 'Trivy',
  osv: 'OSV',
  unknown: '未確認',
};
const rejSummaryEl = document.getElementById('rejectedSummaryNote');
if (rejSummaryEl) {
  const rejCnt = (DATA.kpis && DATA.kpis.rejected_cves) || 0;
  rejSummaryEl.innerHTML = `已撤銷 CVE（不計入待處理）：<strong>${rejCnt}</strong> 筆`;
}
const fT = document.getElementById('fTarget');
DATA.target_cards.forEach(t => { const o = document.createElement('option'); o.value = t.name; o.textContent = t.name; fT.appendChild(o); });
let page = 1; const PAGE_SIZE = 50; let filtered = []; let engFilterMode = 'all';
function renderTable() {
  const q = document.getElementById('q').value.trim().toLowerCase();
  const t = fT.value, s = document.getElementById('fSev').value, e = parseInt(document.getElementById('fEng').value, 10);
  const ffs = document.getElementById('fFixStatus').value;
  const fkevEl = document.getElementById('fKev');
  const fkev = fkevEl ? fkevEl.value : '';
  const fx = document.getElementById('fFixed').checked, ex = document.getElementById('fExc').checked;
  filtered = DATA.rows.filter(r => {
    const fs = r.fix_status || (r.fixed ? 'available' : 'unknown');
    const isRej = Boolean(r.is_rejected) || fs === 'rejected';
    if (ffs === 'active' && (isRej || fs === 'not_affected')) return false;
    else if (ffs === 'rejected' && !isRej) return false;
    else if (ffs !== 'active' && ffs !== 'all' && ffs !== 'rejected' && (isRej || fs !== ffs)) return false;
    if (fkev === 'yes' && !(r.kev && r.kev_checked !== false)) return false;
    if (fkev === 'no' && (r.kev || r.kev_checked === false)) return false;
    if (fkev === 'unchecked' && r.kev_checked !== false) return false;
    if (!ex && r.excepted) return false;
    if (t && r.target !== t) return false;
    if (s && r.severity !== s) return false;
    if (engFilterMode === 'consensus3' && r.engine_count < 3) return false;
    if ((engFilterMode === 'trivy' || engFilterMode === 'grype' || engFilterMode === 'osv') && !(r.engines || []).includes(engFilterMode)) return false;
    if (e && r.engine_count < e) return false;
    if (fx && !r.fixed) return false;
    if (q) {
      const affStr = (r.packages || []).map(p => p.name).join(' ');
      if (!(r.id + ' ' + r.package + ' ' + (r.source_package || '') + ' ' + (r.eco_group || '') + ' ' + affStr + ' ' + r.title + ' ' + r.target + ' ' + (FIX_STATUS_TEXT[fs] || '')).toLowerCase().includes(q)) return false;
    }
    return true;
  });
  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  if (page > totalPages) page = totalPages;
  const start = (page - 1) * PAGE_SIZE;
  const slice = filtered.slice(start, start + PAGE_SIZE);
  const embedStats = DATA.embed_stats || {};
  const byStatusStats = embedStats.by_status || DATA.fix_status_counts || {};
  const byTargetStats = embedStats.by_target || {};
  const bySevStats = embedStats.by_severity || {};
  const hasCompleteStat = (obj, activeOnly) => {
    if (!obj) return false;
    const emb = activeOnly && obj.active_embedded !== undefined ? obj.active_embedded : obj.embedded;
    const tot = activeOnly && obj.active_total !== undefined ? obj.active_total : obj.total;
    return emb !== undefined && tot !== undefined && emb >= tot;
  };

  let catTotal = DATA.rows_total || DATA.rows.length;
  let catEmbedded = DATA.rows.length;
  if (t && byTargetStats[t]) {
    const bt = byTargetStats[t];
    if (ffs === 'all') {
      catTotal = bt.total;
      catEmbedded = bt.embedded;
    } else if (ffs === 'active') {
      catTotal = bt.active_total;
      catEmbedded = bt.active_embedded;
    } else if (bt.by_status && bt.by_status[ffs]) {
      catTotal = bt.by_status[ffs].total;
      catEmbedded = bt.by_status[ffs].embedded;
    } else if (byStatusStats[ffs]) {
      catTotal = byStatusStats[ffs].total;
      catEmbedded = byStatusStats[ffs].embedded;
    }
  } else if (ffs === 'all') {
    catTotal = embedStats.total !== undefined ? embedStats.total : (DATA.rows_total || DATA.rows.length);
    catEmbedded = embedStats.embedded !== undefined ? embedStats.embedded : DATA.rows.length;
  } else if (ffs === 'active') {
    catTotal = embedStats.active_total !== undefined ? embedStats.active_total : (DATA.rows_total || DATA.rows.length);
    catEmbedded = embedStats.active_embedded !== undefined ? embedStats.active_embedded : DATA.rows.length;
  } else if (byStatusStats[ffs]) {
    catTotal = byStatusStats[ffs].total;
    catEmbedded = byStatusStats[ffs].embedded;
  }

  const activeOnly = (ffs === 'active');
  const subsetComplete = (
    (DATA.rows.length >= (DATA.rows_total || DATA.rows.length))
    || (catEmbedded >= catTotal)
    || (fkev === 'yes' && hasCompleteStat(embedStats.kev, activeOnly))
    || (fx && hasCompleteStat(embedStats.fixed, activeOnly))
    || (ffs !== 'all' && ffs !== 'active' && byStatusStats[ffs] && hasCompleteStat(byStatusStats[ffs], false))
    || (t && byTargetStats[t] && (
      hasCompleteStat(byTargetStats[t], false)
      || (activeOnly && hasCompleteStat(byTargetStats[t], true))
      || (ffs !== 'all' && ffs !== 'active' && byTargetStats[t].by_status && hasCompleteStat(byTargetStats[t].by_status[ffs], false))
    ))
    || (s && bySevStats[s] && (
      hasCompleteStat(bySevStats[s], false)
      || (activeOnly && hasCompleteStat(bySevStats[s], true))
    ))
    || (!ex && embedStats.non_excepted && (
      hasCompleteStat(embedStats.non_excepted, false)
      || (activeOnly && hasCompleteStat(embedStats.non_excepted, true))
    ))
  );

  const isTruncated = !subsetComplete && (catEmbedded < catTotal);
  const truncMsg = isTruncated ? `顯示 ${catEmbedded}／共 ${catTotal} 筆，完整內容請看 CSV` : '';
  const truncEl = document.getElementById('embedTruncNotice');
  if (truncEl) {
    if (isTruncated) {
      truncEl.style.display = '';
      truncEl.textContent = `⚠ 明細已截斷：${truncMsg}（目前條件符合 ${filtered.length} 筆）`;
    } else {
      truncEl.style.display = 'none';
      truncEl.textContent = '';
    }
  }
  const allRowsEmbedded = DATA.rows.length >= (DATA.rows_total || DATA.rows.length);
  document.getElementById('rowCount').textContent = isTruncated
    ? `符合 ${filtered.length} 筆（${truncMsg}）`
    : (allRowsEmbedded
      ? `符合 ${filtered.length} 筆（內嵌 ${DATA.rows.length}／全部 ${DATA.rows_total} 筆，完整內容見 findings.csv）`
      : `符合 ${filtered.length} 筆（目前篩選已完整顯示；總表內嵌 ${DATA.rows.length}／全部 ${DATA.rows_total} 筆，完整內容見 findings.csv）`);
  document.getElementById('pageInfo').textContent = `第 ${page}／${totalPages} 頁`;
  document.getElementById('prevPage').disabled = page <= 1;
  document.getElementById('nextPage').disabled = page >= totalPages;
  const tb = document.getElementById('tbody');
  tb.innerHTML = slice.map((r, i) => {
    const rid = String(r.id || '');
    const intelLink = /^CVE-/i.test(rid)
      ? `<a href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(rid.toUpperCase())}" target="_blank" rel="noopener noreferrer">NVD (${esc(rid.toUpperCase())})</a>`
      : (rid.startsWith('GHSA-')
        ? `<a href="https://github.com/advisories/${encodeURIComponent(rid)}" target="_blank" rel="noopener noreferrer">GitHub Advisory (${esc(rid)})</a>`
        : '<span class="small">無對應 NVD 連結</span>');
    const excMeta = [
      r.exception_expires ? `到期：${esc(r.exception_expires)}` : '',
      r.exception_status ? `狀態：${esc(r.exception_status)}` : '',
      r.exception_approver ? `核准人：${esc(r.exception_approver)}` : '',
      r.exception_ticket ? `工單：${esc(r.exception_ticket)}` : '',
    ].filter(Boolean).join('｜');
    const excTags = [
      (r.is_rejected || r.fix_status === 'rejected') ? '<span class="pill exc">已撤銷</span>' : '',
      r.excepted ? '<span class="pill exc">例外</span>' : '',
      r.expired_exception ? '<span class="pill warn">例外已到期</span>' : '',
      r.in_triage ? '<span class="pill eng">評估中</span>' : '',
      r.partial_exception ? `<span class="pill warn wrap-pill">${esc(r.partial_exception)}</span>` : '',
      r.invalid_exception_date ? '<span class="pill crit">到期日格式錯誤</span>' : '',
    ].filter(Boolean).join('');
    const hasExcInfo = Boolean(r.excepted || r.expired_exception || r.in_triage || r.partial_exception || r.invalid_exception_date);
    const pkgsList = Array.isArray(r.packages) ? r.packages : [];
    const pkgDetailText = pkgsList.map(p => p.version ? `${p.name}@${p.version}` : p.name).join(', ');
    const srcLabel = r.source_package ? `${esc(r.eco_group || 'unknown')} / ${esc(r.source_package)}${r.source_inferred ? '（推測）' : ''}` : '-';
    const multiPkgHint = pkgsList.length > 1 ? ` <span class="pill eng">共 ${pkgsList.length} 套件</span>` : '';
    const kevTxt = r.kev_checked === false ? '未確認（未執行 Grype）' : (r.kev ? '是（已知遭利用）' : '否');
    const sevSrcTxt = SEV_SOURCE_TEXT[r.severity_source] || r.severity_source || '';
    return `
    <tr class="data-row" data-idx="${start + i}">
      <td class="wrap-any">${esc(r.target)}</td>
      <td class="mono wrap-any"><div>${esc(r.id)}</div>${excTags ? `<div class="tag-list">${excTags}</div>` : ''}</td>
      <td class="mono wrap-any">${esc(r.package)}${multiPkgHint}<br><span class="small">${esc(r.version)}</span></td>
      <td class="mono wrap-any">${fmtFixCell(r)}</td>
      <td><span class="sev ${esc(r.severity)}">${esc(r.severity)}</span>${sevSrcTxt ? `<div class="small" style="margin-top:3px;">${esc(sevSrcTxt)}</div>` : ''}</td>
      <td>${fmtKevCell(r)}</td>
      <td><span class="pill eng">可信度 ${r.engine_count}/3</span><div class="small wrap-any" style="margin-top:3px;">${esc(r.engines.join(', '))}</div></td>
      <td class="small wrap-any">${r.epss ? (r.epss*100).toFixed(2)+'%' : '-'} / ${r.risk ? r.risk.toFixed(2) : '-'}</td>
    </tr>
    <tr class="detail-row" id="det-${start+i}" style="display:none;"><td colspan="8">
      <strong>說明：</strong>${esc(r.title || '無摘要說明。')}
      <div style="margin-top:4px;"><strong>嚴重度來源：</strong>${esc(sevSrcTxt || '未確認')}｜<strong>已知遭利用：</strong>${esc(kevTxt)}｜<strong>修補判定：</strong>${esc(FIX_STATUS_TEXT[r.fix_status] || r.fix_status || '未確認')}（${esc(FIX_SOURCE_TEXT[r.fix_source] || r.fix_source || '')}）${r.cross_major ? `｜<span class="small" style="color:var(--warn);">${esc(r.cross_major_note || '跨主版本，請先測試相容性')}</span>` : ''}${r.fix_note ? `｜<span class="small">${esc(r.fix_note)}</span>` : ''}${r.engine_fix_summary ? `｜<strong>引擎原始修補說法：</strong><span class="mono wrap-any">${esc(r.engine_fix_summary)}</span>` : ''}</div>
      <div style="margin-top:4px;"><strong>來源套件：</strong><span class="mono">${srcLabel}</span>${pkgDetailText ? `｜<strong>受影響套件：</strong><span class="mono wrap-any">${esc(pkgDetailText)}</span>` : ''}</div>
      <div style="margin-top:4px;"><strong>來源路徑：</strong><span class="mono wrap-any">${esc(r.source_path || '未提供')}</span>｜<strong>官方情資連結：</strong>${intelLink}</div>
      ${(r.is_rejected || r.fix_status === 'rejected') ? '<div style="margin-top:4px;"><strong>已撤銷說明：</strong>此漏洞在 OSV 已被撤銷（Withdrawn / Rejected），不計入待處理。</div>' : ''}
      ${hasExcInfo ? `<div style="margin-top:4px;"><strong>例外資訊：</strong>${esc(r.exception_reason || '無')}${excMeta ? `（${excMeta}）` : ''}</div>` : ''}
      <div style="margin-top:8px;display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
        <button type="button" class="btn-link btn-add-exc" data-target="${esc(r.target)}" data-cve="${esc(r.id)}" data-pkg="${esc(r.source_package || r.package)}">加入例外</button>
        <span class="small exc-feedback" style="color:var(--ok);"></span>
      </div>
    </td></tr>`;
  }).join('');
  tb.querySelectorAll('tr.data-row').forEach(tr => {
    tr.addEventListener('click', () => {
      const det = document.getElementById('det-' + tr.dataset.idx);
      det.style.display = det.style.display === 'none' ? '' : 'none';
    });
  });
  tb.querySelectorAll('.btn-add-exc').forEach(btn => {
    btn.addEventListener('click', async ev => {
      ev.stopPropagation();
      const tgt = btn.dataset.target || '';
      const cve = btn.dataset.cve || '';
      const pkg = btn.dataset.pkg || '';
      const fb = btn.parentElement.querySelector('.exc-feedback');
      if (window.location.protocol === 'http:' || window.location.protocol === 'https:') {
        const url = `/?tab=exceptions&target=${encodeURIComponent(tgt)}&cve=${encodeURIComponent(cve)}&pkg=${encodeURIComponent(pkg)}`;
        window.open(url, '_blank', 'noopener');
        if (fb) fb.textContent = '已於新分頁開啟 Web Console 例外設定表單。';
        return;
      }
      const clipText = `${tgt} / ${cve} / ${pkg}`;
      let copied = false;
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(clipText);
          copied = true;
        }
      } catch (_) {}
      if (!copied) {
        try {
          const ta = document.createElement('textarea');
          ta.value = clipText;
          ta.style.position = 'fixed';
          ta.style.opacity = '0';
          document.body.appendChild(ta);
          ta.select();
          copied = document.execCommand('copy');
          document.body.removeChild(ta);
        } catch (_) {}
      }
      if (fb) {
        fb.textContent = copied
          ? `已複製（${clipText}），請貼至 Web Console 例外清單。`
          : `離線模式請手動複製：${clipText}`;
      }
    });
  });
}
document.querySelectorAll('#engFilterBar .pill-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('#engFilterBar .pill-btn').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    engFilterMode = btn.dataset.eng;
    const fEng = document.getElementById('fEng');
    if (engFilterMode === 'all') fEng.value = '0';
    else if (engFilterMode === 'consensus3') fEng.value = '3';
    else if (fEng.value === '3') fEng.value = '0';
    page = 1;
    renderTable();
  });
});
document.getElementById('fEng').addEventListener('input', () => {
  const val = document.getElementById('fEng').value;
  if (val === '3') {
    engFilterMode = 'consensus3';
    document.querySelectorAll('#engFilterBar .pill-btn').forEach(b => b.classList.toggle('active', b.dataset.eng === 'consensus3'));
  } else if (engFilterMode === 'consensus3') {
    engFilterMode = 'all';
    document.querySelectorAll('#engFilterBar .pill-btn').forEach(b => b.classList.toggle('active', b.dataset.eng === 'all'));
  }
  page = 1;
  renderTable();
});
['q','fTarget','fSev','fFixStatus','fKev','fFixed','fExc'].forEach(id => { const el = document.getElementById(id); if (el) el.addEventListener('input', () => { page = 1; renderTable(); }); });
document.getElementById('prevPage').addEventListener('click', () => { if (page > 1) { page--; renderTable(); } });
document.getElementById('nextPage').addEventListener('click', () => { page++; renderTable(); });
renderTable();

// Tab 5: Per-host diff + package diff (lazy-loaded summary.json + HTTP index.json + offline file picker + engine filter)
const diffBox = document.getElementById('diffBox');
const diffSelect = document.getElementById('diffSelect');
const diffEng = document.getElementById('diffEng');
const diffFile = document.getElementById('diffFile');
const diffCurWrap = document.getElementById('diffCurWrap');
const diffCurFile = document.getElementById('diffCurFile');
const diffReset = document.getElementById('diffReset');
const diffStatus = document.getElementById('diffStatus');
const DEFAULT_DIFF_EMPTY = '找不到同一台主機（相同識別碼）的上次掃描紀錄。下次再掃描同一批主機時，這裡會自動列出各主機的漏洞與套件變化。';
let cachedCurSummary = null;
let selectedBaseDoc = null;
let selectedBaseLabel = '';

function summaryHasEngines(doc) {
  const km = (doc && doc.key_meta) || {};
  const vals = Object.values(km);
  if (!vals.length) return true;
  return vals.some(m => m && Array.isArray(m.engines));
}

function summaryHasCanonicalIndex(doc) {
  if (!doc || typeof doc !== 'object') return false;
  const dbMeta = doc.db_metadata;
  let ub = null;
  if (dbMeta && typeof dbMeta === 'object') {
    ub = dbMeta.ubuntu || (dbMeta.engines && dbMeta.engines.ubuntu);
  }
  if (!ub && doc.ubuntu_db !== undefined) {
    if (typeof doc.ubuntu_db === 'boolean') return doc.ubuntu_db;
    if (typeof doc.ubuntu_db === 'object') ub = doc.ubuntu_db;
  }
  if (!ub || typeof ub !== 'object') return false;
  const status = String(ub.status || ub.freshness || '').trim().toLowerCase();
  if (['missing', 'corrupted', 'error', 'unavailable', 'none'].includes(status)) return false;
  if (ub.present === false) return false;
  if (status === 'ok' || status === 'stale') return true;
  return Boolean(ub.present);
}

function buildCanonicalDiffNotice(prevHas, curHas) {
  if (Boolean(prevHas) === Boolean(curHas)) return '';
  const sideDesc = curHas
    ? '本次報告已套用 Canonical 官方漏洞索引，但前次基準報告未套用（或索引損壞）'
    : '前次基準報告已套用 Canonical 官方漏洞索引，但本次報告未套用（或索引損壞）';
  return `注意：${sideDesc}。由於僅一方套用 Canonical 官方索引，增減數字可能源於資料來源與修補判定基準差異，而非主機環境突然惡化或改善。`;
}

function normalizeScanMode(val) {
  const raw = (val && typeof val === 'object') ? val.scan_mode : val;
  const s = String(raw || '').trim().toLowerCase();
  return (s === 'online' || s === 'offline') ? s : '';
}

function buildScanModeDiffNotice(curSummary, baseSummary) {
  const curMode = normalizeScanMode(curSummary);
  const baseMode = normalizeScanMode(baseSummary);
  if (!curMode || !baseMode || curMode === baseMode) return '';
  const modeLabel = { online: '線上掃描', offline: '離線掃描' };
  return `注意：本次為${modeLabel[curMode]}、基準為${modeLabel[baseMode]}，兩者使用的漏洞資料來源與快照時間不同，差異筆數可能包含模式差異而非環境實際變化。`;
}

const JS_SEV_ORDER = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, NEGLIGIBLE: 0, UNKNOWN: 0 };

function renderUnmatchedCard(unmatchedCur, unmatchedBase) {
  const cur = Array.isArray(unmatchedCur) ? unmatchedCur : [];
  const base = Array.isArray(unmatchedBase) ? unmatchedBase : [];
  if (!cur.length && !base.length) return '';
  const curItems = cur.map(u => {
    const note = u.same_name_in_base ? '（基準報告有同名主機但識別碼不同，可能為重建更換 machine-id）' : '（本次新納入或識別碼變更）';
    return `<li><span class="pill eol-alert">未配對／新增主機</span><strong>${esc(u.target)}</strong> <span class="mono small">(${esc(u.target_uid || '-')})</span> <span class="small">待修 ${u.active_total ?? 0} 筆｜高危可修 ${u.high_fixable ?? 0} 筆 ${esc(note)}</span></li>`;
  }).join('');
  const baseItems = base.map(u => {
    const note = u.same_name_in_current ? '（本次有同名主機但識別碼不同）' : '（本次掃描未包含）';
    return `<li><span class="pill exc">基準主機未出現</span><strong>${esc(u.target)}</strong> <span class="mono small">(${esc(u.target_uid || '-')})</span> <span class="small">基準：${esc(u.base_dir || '-')}｜原待修 ${u.active_total ?? 0} 筆 ${esc(note)}</span></li>`;
  }).join('');
  return `<div class="diff-unmatched-card">
    <h3>未配對／新增主機（可能為重建更換 machine-id 或本次新納入）</h3>
    <ul class="diff-unmatched-list">${curItems}${baseItems}</ul>
  </div>`;
}

function renderFixLabel(item, hasFixMeta) {
  if (hasFixMeta === false || typeof item.fixed !== 'boolean') return '<span class="small">-</span>';
  const fsText = {
    available: '一般更新可修',
    pro: '需 Ubuntu Pro',
    none: '目前沒有修補',
    unknown: '未確認',
    not_affected: '官方判定已修補',
  };
  if (item.fix_status && fsText[item.fix_status]) {
    const cls = item.fixed ? (item.fix_status === 'pro' ? 'eol-alert' : 'ok') : (item.fix_status === 'unknown' ? 'warn' : 'exc');
    return `<span class="pill ${cls}">${esc(fsText[item.fix_status])}</span>`;
  }
  return item.fixed ? '<span class="pill ok">可修補</span>' : '<span class="pill exc">無修補／未確認</span>';
}

function renderDiffList(diffData, emptyMsg, engineFallback) {
  const isArr = Array.isArray(diffData);
  if (!isArr && diffData && diffData.schema_mismatch) {
    const msg = diffData.schema_mismatch_message || '計算方式已更新，請以新版重新掃描作為基準';
    diffBox.innerHTML = `<div class="note-box" style="border-left-color:var(--crit);background:#FDE8EA;color:#9E1122;font-weight:600;">${esc(msg)}</div>`;
    return;
  }
  const diffs = isArr ? diffData : ((diffData && diffData.matched) || []);
  const unmatchedCur = isArr ? [] : ((diffData && diffData.unmatched_current) || []);
  const unmatchedBase = isArr ? [] : ((diffData && diffData.unmatched_base) || []);
  const missingExcDiff = (!isArr && diffData && diffData.has_exception_diff === false)
    || diffs.some(hd => hd && !hd.schema_mismatch && hd.has_exception_diff === false);
  const canonicalMismatch = (!isArr && diffData && diffData.canonical_index_mismatch)
    || diffs.some(hd => hd && !hd.schema_mismatch && hd.canonical_index_mismatch);
  let canonicalMsg = (!isArr && diffData && diffData.canonical_index_mismatch_message) || '';
  if (!canonicalMsg && canonicalMismatch) {
    const hdWithMsg = diffs.find(hd => hd && !hd.schema_mismatch && hd.canonical_index_mismatch_message);
    canonicalMsg = (hdWithMsg && hdWithMsg.canonical_index_mismatch_message)
      || '注意：本次與前次報告僅一方套用 Canonical 官方索引，增減數字可能源於資料來源差異而非環境突然惡化或改善。';
  }
  const modeMismatch = (!isArr && diffData && diffData.mode_mismatch)
    || diffs.some(hd => hd && !hd.schema_mismatch && hd.mode_mismatch);
  let modeMsg = (!isArr && diffData && diffData.mode_mismatch_message) || '';
  if (!modeMsg && modeMismatch) {
    const hdWithModeMsg = diffs.find(hd => hd && !hd.schema_mismatch && hd.mode_mismatch_message);
    modeMsg = (hdWithModeMsg && hdWithModeMsg.mode_mismatch_message)
      || '注意：本次與基準報告的掃描模式（線上／離線）不同，兩者使用的漏洞資料來源與快照時間不同，差異筆數可能包含模式差異而非環境實際變化。';
  }
  const notice = (engineFallback
    ? '<div class="note-box" style="margin-bottom:12px;">所比較的舊版 summary.json 未包含各工具別標記，無法依單一工具篩選，已自動顯示全部工具結果。</div>'
    : '')
    + (modeMismatch
      ? `<div class="note-box" style="margin-bottom:12px;border-left-color:#B07A00;background:#FFF6E5;font-weight:600;">⚠ ${esc(modeMsg)}</div>`
      : '')
    + (canonicalMismatch
      ? `<div class="note-box" style="margin-bottom:12px;border-left-color:#B07A00;background:#FFF6E5;font-weight:600;">⚠ ${esc(canonicalMsg)}</div>`
      : '')
    + (missingExcDiff
      ? '<div class="note-box" style="margin-bottom:12px;">基準或本次報告缺少例外明細資料，無法區分例外新增或失效造成的變動。</div>'
      : '');
  const unmatchedHtml = renderUnmatchedCard(unmatchedCur, unmatchedBase);
  if (!diffs || !diffs.length) {
    diffBox.innerHTML = notice + unmatchedHtml + `<div class="small">${esc(emptyMsg)}</div>`;
    return;
  }
  diffBox.innerHTML = notice + unmatchedHtml + diffs.map((hd, idx) => {
    if (hd && hd.schema_mismatch) {
      const msg = hd.schema_mismatch_message || '計算方式已更新，請以新版重新掃描作為基準';
      return `<details class="host-acc warn" ${idx === 0 ? 'open' : ''}>
        <summary>
          <div><strong>${esc(hd.target)}</strong> <span class="mono small">(${esc(hd.target_uid || '-')})</span>
            <span class="small" style="margin-left:8px;">基準：${esc(hd.base_dir || '-')}</span></div>
          <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;">
            <span class="pill warn">基準版本過舊</span>
          </div>
        </summary>
        <div style="padding:12px 16px;border-top:1px solid #EFEFEF;">
          <div class="note-box" style="border-left-color:var(--crit);background:#FDE8EA;color:#9E1122;font-weight:600;margin:0;">${esc(msg)}</div>
        </div>
      </details>`;
    }
    const hasFix = hd.has_fix_meta !== false;
    const cveRows = [
      ...(hd.resolved_sample || []).map(x => `<tr><td><span class="pill ok">已解決</span></td><td class="mono">${esc(x.id)}</td><td class="mono">${esc(x.package)}</td><td>${esc(x.severity || '-')}</td><td>${renderFixLabel(x, hasFix)}</td></tr>`),
      ...(hd.added_sample || []).map(x => `<tr><td><span class="pill crit">新增</span></td><td class="mono">${esc(x.id)}</td><td class="mono">${esc(x.package)}</td><td>${esc(x.severity || '-')}</td><td>${renderFixLabel(x, hasFix)}</td></tr>`),
    ].join('') || '<tr><td colspan="5">漏洞無變化。</td></tr>';

    const reenteredList = hd.reentered_from_exception || [];
    const reenteredCnt = hd.reentered_count || reenteredList.length || 0;
    const reenteredHtml = reenteredCnt > 0 ? `
      <h3>例外失效，重新列入（${reenteredCnt}）</h3>
      <div class="table-wrap"><table><colgroup><col style="width:18%"><col style="width:20%"><col style="width:26%"><col style="width:12%"><col style="width:12%"><col style="width:12%"></colgroup>
      <thead><tr><th>狀態</th><th>CVE／編號</th><th>套件</th><th>嚴重度</th><th>修補狀態</th><th>原因／狀態</th></tr></thead>
      <tbody>${reenteredList.map(x => {
        const info = [x.exception_status, x.exception_reason].filter(Boolean).join('：') || '-';
        return `<tr><td><span class="pill warn">例外失效，重新列入</span></td><td class="mono wrap-any">${esc(x.id)}</td><td class="mono wrap-any">${esc(x.package)}</td><td>${esc(x.severity || '-')}</td><td>${renderFixLabel(x, hasFix)}</td><td class="small">${esc(info)}</td></tr>`;
      }).join('')}</tbody></table></div>` : '';

    const newlyExcList = hd.newly_excepted || [];
    const newlyExcCnt = hd.newly_excepted_count || newlyExcList.length || 0;
    const newlyExcHtml = newlyExcCnt > 0 ? `
      <h3>已設例外（${newlyExcCnt}）</h3>
      <div class="table-wrap"><table><colgroup><col style="width:14%"><col style="width:22%"><col style="width:26%"><col style="width:12%"><col style="width:12%"><col style="width:14%"></colgroup>
      <thead><tr><th>狀態</th><th>CVE／編號</th><th>套件</th><th>嚴重度</th><th>修補狀態</th><th>例外原因</th></tr></thead>
      <tbody>${newlyExcList.map(x => `<tr><td><span class="pill exc">已設例外</span></td><td class="mono wrap-any">${esc(x.id)}</td><td class="mono wrap-any">${esc(x.package)}</td><td>${esc(x.severity || '-')}</td><td>${renderFixLabel(x, hasFix)}</td><td class="small">${esc(x.exception_reason || '-')}</td></tr>`).join('')}</tbody></table></div>` : '';

    let pkgHtml = '';
    if (hd.pkg_diff_available) {
      const prows = [
        ...(hd.pkg_upgraded || []).map(p => `<tr><td><span class="pill eng">版本變更</span></td><td class="mono wrap-any">${esc(p.name)}</td><td class="mono wrap-any">${esc(p.old)} → ${esc(p.new)}</td></tr>`),
        ...(hd.pkg_added || []).map(p => `<tr><td><span class="pill warn">新安裝</span></td><td class="mono wrap-any">${esc(p.name)}</td><td class="mono wrap-any">${esc(p.ver)}</td></tr>`),
        ...(hd.pkg_removed || []).map(p => `<tr><td><span class="pill exc">已移除</span></td><td class="mono wrap-any">${esc(p.name)}</td><td class="mono wrap-any">${esc(p.ver)}</td></tr>`),
      ].join('') || '<tr><td colspan="3">套件清單無變化。</td></tr>';
      pkgHtml = `<h3>套件變化（版本變更 ${hd.pkg_upgraded_total}｜新安裝 ${hd.pkg_added_total}｜已移除 ${hd.pkg_removed_total}）</h3>
        <div class="table-wrap"><table><colgroup><col style="width:16%"><col style="width:28%"><col style="width:56%"></colgroup>
        <thead><tr><th>動作</th><th>套件</th><th>版本變化</th></tr></thead><tbody>${prows}</tbody></table></div>`;
    } else {
      pkgHtml = '<div class="small" style="margin-top:8px;">前一份報告尚未記錄套件清冊（需由 Syft SBOM 產生），下次掃描起會自動比較套件變化。</div>';
    }

    const fixPills = hasFix ? `
      <span class="pill ${hd.added_fixable_count > 0 ? 'warn' : 'ok'}">可修補 -${hd.resolved_fixable_count} / +${hd.added_fixable_count}</span>
      <span class="pill ${(hd.cur_high_fixable || 0) > (hd.prev_high_fixable || 0) ? 'crit' : 'eng'}">高危可修 ${hd.prev_high_fixable ?? 0} → ${hd.cur_high_fixable ?? 0}</span>
      <span class="pill exc">無修補／未確認 ${hd.resolved_unfixable_count > 0 ? `-${hd.resolved_unfixable_count} / ` : ''}+${hd.added_unfixable_count}</span>
    ` : '';
    const excPills = [
      reenteredCnt > 0 ? `<span class="pill warn">例外失效，重新列入 +${reenteredCnt}</span>` : '',
      newlyExcCnt > 0 ? `<span class="pill exc">已設例外 ${newlyExcCnt}</span>` : '',
    ].filter(Boolean).join('');
    const fixSummaryBanner = hasFix ? `
      <div class="diff-fix-summary">
        <span><strong>可修補變化：</strong>已解決 <strong>${hd.resolved_fixable_count}</strong>／新增 <strong>${hd.added_fixable_count}</strong>（高危可修 <strong>${hd.prev_high_fixable ?? 0} → ${hd.cur_high_fixable ?? 0}</strong>）</span>
        <span><strong>無修補／未確認變化：</strong>已解決 <strong>${hd.resolved_unfixable_count}</strong>／新增 <strong>${hd.added_unfixable_count}</strong></span>
      </div>
    ` : '';
    const accLevel = hasFix
      ? ((hd.added_fixable_count > 0 || reenteredCnt > 0 || (hd.cur_high_fixable || 0) > (hd.prev_high_fixable || 0)) ? 'warn' : 'ok')
      : ((hd.added_count > 0 || reenteredCnt > 0) ? 'warn' : 'ok');

    return `<details class="host-acc ${accLevel}" ${idx === 0 ? 'open' : ''}>
      <summary>
        <div><strong>${esc(hd.target)}</strong> <span class="mono small">(${esc(hd.target_uid)})</span>
          <span class="small" style="margin-left:8px;">基準：${esc(hd.base_dir)}</span></div>
        <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;">
          <span class="pill ok">-${hd.resolved_count}</span>
          <span class="pill crit">+${hd.added_count}</span>
          <span class="small">持續 ${hd.persisted_count}</span>
          ${excPills}
          ${fixPills}
        </div>
      </summary>
      <div style="padding:12px 16px;border-top:1px solid #EFEFEF;">
        ${(hd.prev_image_id || hd.cur_image_id) ? `<div class="small" style="margin-bottom:8px;">映像指紋：<span class="mono">${esc(hd.prev_image_id || '-')}</span> → <span class="mono">${esc(hd.cur_image_id || '-')}</span></div>` : ''}
        ${fixSummaryBanner}
        <h3>漏洞變化（已解決 ${hd.resolved_count}｜新增 ${hd.added_count}｜持續 ${hd.persisted_count}）</h3>
        <div class="table-wrap"><table><colgroup><col style="width:12%"><col style="width:24%"><col style="width:36%"><col style="width:14%"><col style="width:14%"></colgroup>
        <thead><tr><th>狀態</th><th>CVE／編號</th><th>套件</th><th>嚴重度</th><th>修補狀態</th></tr></thead><tbody>${cveRows}</tbody></table></div>
        ${reenteredHtml}
        ${newlyExcHtml}
        ${pkgHtml}
      </div>
    </details>`;
  }).join('');
}

function cvePkgKey(fullKey) {
  const parts = String(fullKey || '').split('|');
  if (parts.length >= 4) {
    return `${parts[1]}|${parts[2].trim().toLowerCase()}|${parts.slice(3).join('|').trim().toLowerCase()}`;
  }
  if (parts.length >= 3) {
    return `${parts[1]}|${parts[2].trim().toLowerCase()}`;
  }
  return fullKey;
}

function parseCvePkg(cp) {
  const parts = String(cp || '').split('|');
  if (parts.length >= 3) {
    return { id: parts[0], eco_group: parts[1], package: parts.slice(2).join('|') };
  }
  if (parts.length === 2) {
    return { id: parts[0], package: parts[1] };
  }
  return { id: cp, package: '' };
}

function buildJsCpMap(activeKeys, targetName, metaDict, engFilter, canFilterByEngine) {
  const out = new Map();
  const prefix = targetName + '|';
  for (const k of (activeKeys || [])) {
    if (!k.startsWith(prefix)) continue;
    const rawM = metaDict[k];
    if (engFilter && canFilterByEngine) {
      const em = rawM && rawM.engines;
      if (!Array.isArray(em) || !em.includes(engFilter)) continue;
    }
    const cp = cvePkgKey(k);
    const entry = rawM ? Object.assign({}, rawM) : parseCvePkg(cp);
    const prevEntry = out.get(cp);
    if (!prevEntry) {
      out.set(cp, entry);
    } else {
      if ((JS_SEV_ORDER[entry.severity] || 0) > (JS_SEV_ORDER[prevEntry.severity] || 0)) {
        prevEntry.severity = entry.severity;
      }
      if (entry.fixed) prevEntry.fixed = true;
    }
  }
  return out;
}

function summarizeJsCpStats(cpList, cpMap) {
  let total = 0, fixable = 0, highFixable = 0;
  for (const cp of cpList) {
    total++;
    const m = cpMap.get(cp) || {};
    if (m.fixed) {
      fixable++;
      if (m.severity === 'CRITICAL' || m.severity === 'HIGH') highFixable++;
    }
  }
  return { total, fixable, unfixable: total - fixable, high_fixable: highFixable };
}

function computeHostDiffs(curSummary, prevDoc, engineFilter = '') {
  const curHasExc = Boolean(curSummary && Array.isArray(curSummary.excepted_keys));
  const prevHasExc = Boolean(prevDoc && Array.isArray(prevDoc.excepted_keys));
  const hasExcDiff = curHasExc && prevHasExc;
  const curHasCan = summaryHasCanonicalIndex(curSummary);
  const prevHasCan = summaryHasCanonicalIndex(prevDoc);
  const canMismatch = Boolean(curSummary && prevDoc && typeof prevDoc === 'object' && curHasCan !== prevHasCan);
  const canMsg = canMismatch ? buildCanonicalDiffNotice(prevHasCan, curHasCan) : '';
  const modeMsg = buildScanModeDiffNotice(curSummary, prevDoc);
  const modeMismatch = Boolean(modeMsg);
  const emptyRes = {
    matched: [],
    unmatched_current: [],
    unmatched_base: [],
    engine_fallback: false,
    has_exception_diff: hasExcDiff,
    canonical_index_mismatch: canMismatch,
    canonical_index_mismatch_message: canMsg,
    mode_mismatch: modeMismatch,
    mode_mismatch_message: modeMsg,
    schema_mismatch: false,
    schema_mismatch_message: '',
  };
  if (!curSummary || !prevDoc || typeof prevDoc !== 'object') return emptyRes;
  if (curSummary.schema_version !== __SCHEMA_VERSION__ || prevDoc.schema_version !== __SCHEMA_VERSION__) {
    return {
      matched: [],
      unmatched_current: [],
      unmatched_base: [],
      engine_fallback: false,
      has_exception_diff: false,
      canonical_index_mismatch: false,
      canonical_index_mismatch_message: '',
      mode_mismatch: false,
      mode_mismatch_message: '',
      schema_mismatch: true,
      schema_mismatch_message: '計算方式已更新，請以新版重新掃描作為基準',
    };
  }
  const results = [];
  const unmatchedCurrent = [];
  const matchedPrevNames = new Set();
  const matchedUids = new Set();
  const curMeta = curSummary.key_meta || {};
  const curTargetMeta = curSummary.target_meta || {};
  const curPkgsAll = curSummary.packages || {};
  const prevTargetMeta = prevDoc.target_meta || {};
  const prevMeta = prevDoc.key_meta || {};
  const prevPkgsAll = prevDoc.packages || {};
  const curActive = curSummary.active_keys || [];
  const prevActive = prevDoc.active_keys || [];
  const curExcepted = hasExcDiff ? curSummary.excepted_keys : [];
  const prevExcepted = hasExcDiff ? prevDoc.excepted_keys : [];
  const curExcMeta = Object.assign({}, curMeta, curSummary.excepted_meta || {});
  const prevExcMeta = Object.assign({}, prevMeta, prevDoc.excepted_meta || {});
  const prevTargets = prevDoc.targets || [];
  const hasPrevMeta = Object.keys(prevTargetMeta).length > 0;
  const eng = engineFilter || '';
  const canFilterByEngine = !eng || (summaryHasEngines(curSummary) && summaryHasEngines(prevDoc));
  const engineFallback = Boolean(eng && !canFilterByEngine);

  for (const [tname, tinfo] of Object.entries(curTargetMeta)) {
    const uid = (tinfo && tinfo.target_uid) || '';
    let matchedPrevName = null;
    if (uid) {
      for (const [pname, pinfo] of Object.entries(prevTargetMeta)) {
        if (pinfo && pinfo.target_uid === uid) {
          matchedPrevName = pname;
          break;
        }
      }
    }
    if (!matchedPrevName && !hasPrevMeta && prevTargets.includes(tname)) {
      matchedPrevName = tname;
    }
    if (!matchedPrevName) {
      const cMap = buildJsCpMap(curActive, tname, curMeta, eng, canFilterByEngine);
      const cSt = summarizeJsCpStats(Array.from(cMap.keys()), cMap);
      unmatchedCurrent.push({
        target: tname,
        target_uid: uid,
        kind: (tinfo && tinfo.kind) || '',
        image_id: (tinfo && tinfo.image_id) || '',
        active_total: cSt.total,
        fixable_total: cSt.fixable,
        high_fixable: cSt.high_fixable,
      });
      continue;
    }

    if (uid) matchedUids.add(uid);
    matchedPrevNames.add(matchedPrevName);

    const curMap = buildJsCpMap(curActive, tname, curMeta, eng, canFilterByEngine);
    const prevMap = buildJsCpMap(prevActive, matchedPrevName, prevMeta, eng, canFilterByEngine);
    const curExcMap = hasExcDiff ? buildJsCpMap(curExcepted, tname, curExcMeta, eng, canFilterByEngine) : new Map();
    const prevExcMap = hasExcDiff ? buildJsCpMap(prevExcepted, matchedPrevName, prevExcMeta, eng, canFilterByEngine) : new Map();

    const addedCp = [];
    const resolvedCp = [];
    const reenteredCp = [];
    const newlyExceptedCp = [];
    let persistedCnt = 0;
    for (const cp of curMap.keys()) {
      if (prevMap.has(cp)) {
        persistedCnt++;
      } else if (hasExcDiff && prevExcMap.has(cp)) {
        reenteredCp.push(cp);
      } else {
        addedCp.push(cp);
      }
    }
    for (const cp of prevMap.keys()) {
      if (!curMap.has(cp)) {
        if (hasExcDiff && curExcMap.has(cp)) {
          newlyExceptedCp.push(cp);
        } else {
          resolvedCp.push(cp);
        }
      }
    }
    const sortByImpact = map => (a, b) => {
      const ma = map.get(a) || {}, mb = map.get(b) || {};
      const df = (mb.fixed ? 1 : 0) - (ma.fixed ? 1 : 0);
      if (df !== 0) return df;
      const ds = (JS_SEV_ORDER[mb.severity] || 0) - (JS_SEV_ORDER[ma.severity] || 0);
      if (ds !== 0) return ds;
      return a.localeCompare(b);
    };
    addedCp.sort(sortByImpact(curMap));
    resolvedCp.sort(sortByImpact(prevMap));
    reenteredCp.sort(sortByImpact(curMap));
    newlyExceptedCp.sort(sortByImpact(curExcMap));

    const curVals = Array.from(curMap.values());
    const prevVals = Array.from(prevMap.values());
    const hasFixMeta = (curVals.length === 0 || curVals.some(m => typeof m.fixed === 'boolean'))
      && (prevVals.length === 0 || prevVals.some(m => typeof m.fixed === 'boolean'));
    const resSt = summarizeJsCpStats(resolvedCp, prevMap);
    const addSt = summarizeJsCpStats(addedCp, curMap);
    const prevSt = summarizeJsCpStats(Array.from(prevMap.keys()), prevMap);
    const curSt = summarizeJsCpStats(Array.from(curMap.keys()), curMap);

    const enrichReentered = cp => {
      const item = Object.assign({}, curMap.get(cp) || parseCvePkg(cp));
      const pex = prevExcMap.get(cp) || {};
      if (!item.exception_reason && pex.exception_reason) item.exception_reason = pex.exception_reason;
      if (!item.exception_status && pex.exception_status) item.exception_status = pex.exception_status;
      return item;
    };
    const enrichNewlyExc = cp => {
      const item = Object.assign({}, curExcMap.get(cp) || parseCvePkg(cp));
      const pm = prevMap.get(cp) || {};
      for (const fld of ['target', 'id', 'package', 'pkg_key', 'severity', 'fixed', 'fixed_version', 'engines']) {
        if (item[fld] === undefined && pm[fld] !== undefined) item[fld] = pm[fld];
      }
      return item;
    };

    const cpkgs = curPkgsAll[tname] || {};
    const ppkgs = prevPkgsAll[matchedPrevName] || {};
    const pkgUpgraded = [], pkgAdded = [], pkgRemoved = [];
    const pkgDiffAvailable = Object.keys(cpkgs).length > 0 && Object.keys(ppkgs).length > 0;
    if (pkgDiffAvailable) {
      const allPkgNames = Array.from(new Set([...Object.keys(cpkgs), ...Object.keys(ppkgs)])).sort();
      for (const pname of allPkgNames) {
        const ov = ppkgs[pname];
        const nv = cpkgs[pname];
        if (ov && nv && ov !== nv) pkgUpgraded.push({ name: pname, old: ov, new: nv });
        else if (nv && !ov) pkgAdded.push({ name: pname, ver: nv });
        else if (ov && !nv) pkgRemoved.push({ name: pname, ver: ov });
      }
    }

    const prevImg = (prevTargetMeta[matchedPrevName] && prevTargetMeta[matchedPrevName].image_id) || '';
    const curImg = (tinfo && tinfo.image_id) || '';
    results.push({
      target: tname,
      target_uid: uid,
      base_dir: prevDoc.report_dir || '(匯入檔案)',
      base_time: prevDoc.generated_at || '',
      prev_image_id: prevImg,
      cur_image_id: curImg,
      has_exception_diff: hasExcDiff,
      resolved_count: resSt.total,
      added_count: addSt.total,
      persisted_count: persistedCnt,
      reentered_count: reenteredCp.length,
      newly_excepted_count: newlyExceptedCp.length,
      has_fix_meta: hasFixMeta,
      resolved_fixable_count: resSt.fixable,
      resolved_unfixable_count: resSt.unfixable,
      resolved_high_fixable_count: resSt.high_fixable,
      added_fixable_count: addSt.fixable,
      added_unfixable_count: addSt.unfixable,
      added_high_fixable_count: addSt.high_fixable,
      prev_fixable: prevSt.fixable,
      cur_fixable: curSt.fixable,
      prev_unfixable: prevSt.unfixable,
      cur_unfixable: curSt.unfixable,
      prev_high_fixable: prevSt.high_fixable,
      cur_high_fixable: curSt.high_fixable,
      resolved_sample: resolvedCp.slice(0, 120).map(cp => prevMap.get(cp) || parseCvePkg(cp)),
      added_sample: addedCp.slice(0, 120).map(cp => curMap.get(cp) || parseCvePkg(cp)),
      reentered_from_exception: reenteredCp.slice(0, 120).map(enrichReentered),
      newly_excepted: newlyExceptedCp.slice(0, 120).map(enrichNewlyExc),
      engine_fallback: engineFallback,
      pkg_diff_available: pkgDiffAvailable,
      pkg_upgraded: pkgUpgraded.slice(0, 120),
      pkg_upgraded_total: pkgUpgraded.length,
      pkg_added: pkgAdded.slice(0, 80),
      pkg_added_total: pkgAdded.length,
      pkg_removed: pkgRemoved.slice(0, 80),
      pkg_removed_total: pkgRemoved.length,
    });
  }

  const unmatchedBase = [];
  if (hasPrevMeta) {
    for (const [pname, pinfo] of Object.entries(prevTargetMeta)) {
      const puid = (pinfo && pinfo.target_uid) || '';
      if ((puid && matchedUids.has(puid)) || matchedPrevNames.has(pname)) continue;
      const pMap = buildJsCpMap(prevActive, pname, prevMeta, eng, canFilterByEngine);
      const pSt = summarizeJsCpStats(Array.from(pMap.keys()), pMap);
      unmatchedBase.push({
        target: pname,
        target_uid: puid,
        kind: (pinfo && pinfo.kind) || '',
        base_dir: prevDoc.report_dir || '(匯入檔案)',
        base_time: prevDoc.generated_at || '',
        active_total: pSt.total,
        fixable_total: pSt.fixable,
        high_fixable: pSt.high_fixable,
      });
    }
  } else {
    for (const pname of prevTargets) {
      if (matchedPrevNames.has(pname)) continue;
      const pMap = buildJsCpMap(prevActive, pname, prevMeta, eng, canFilterByEngine);
      const pSt = summarizeJsCpStats(Array.from(pMap.keys()), pMap);
      unmatchedBase.push({
        target: pname,
        target_uid: '',
        kind: '',
        base_dir: prevDoc.report_dir || '(匯入檔案)',
        base_time: prevDoc.generated_at || '',
        active_total: pSt.total,
        fixable_total: pSt.fixable,
        high_fixable: pSt.high_fixable,
      });
    }
  }

  const curUnmatchedNames = new Set(unmatchedCurrent.map(u => u.target));
  const baseUnmatchedNames = new Set(unmatchedBase.map(u => u.target));
  unmatchedCurrent.forEach(u => { u.same_name_in_base = baseUnmatchedNames.has(u.target); });
  unmatchedBase.forEach(u => { u.same_name_in_current = curUnmatchedNames.has(u.target); });

  return {
    matched: results,
    unmatched_current: unmatchedCurrent,
    unmatched_base: unmatchedBase,
    engine_fallback: engineFallback,
    has_exception_diff: hasExcDiff,
    canonical_index_mismatch: canMismatch,
    canonical_index_mismatch_message: canMsg,
    mode_mismatch: modeMismatch,
    mode_mismatch_message: modeMsg,
    schema_mismatch: false,
    schema_mismatch_message: '',
  };
}

async function getCurSummary() {
  if (cachedCurSummary) return cachedCurSummary;
  if (window.location.protocol === 'file:') {
    throw new Error('file:// 無法直接 fetch ./summary.json');
  }
  const r = await fetch('./summary.json', { cache: 'no-store' });
  if (!r.ok) throw new Error('HTTP ' + r.status);
  const doc = await r.json();
  cachedCurSummary = doc;
  return doc;
}

function getDefaultDiffsForEngine(eng) {
  const unm = DATA.diff_unmatched || {};
  const baseRes = {
    unmatched_current: unm.unmatched_current || [],
    unmatched_base: unm.unmatched_base || [],
    canonical_index_mismatch: Boolean(DATA.diff_canonical_mismatch),
    canonical_index_mismatch_message: DATA.diff_canonical_mismatch_message || '',
    mode_mismatch: Boolean(DATA.diff_mode_mismatch),
    mode_mismatch_message: DATA.diff_mode_mismatch_message || '',
    schema_mismatch: Boolean(DATA.diff_schema_mismatch),
    schema_mismatch_message: DATA.diff_schema_mismatch_message || '',
  };
  if (baseRes.schema_mismatch) {
    return Object.assign({ matched: [], fallback: false }, baseRes);
  }
  if (!eng) return Object.assign({ matched: DATA.host_diffs || [], fallback: false }, baseRes);
  let fallback = false;
  const mapped = (DATA.host_diffs || []).map(hd => {
    if (hd && hd.schema_mismatch) return hd;
    if (hd.has_engine_diff === false || !hd.by_engine || !hd.by_engine[eng]) {
      fallback = true;
      return hd;
    }
    return Object.assign({}, hd, hd.by_engine[eng]);
  });
  return Object.assign({ matched: mapped, fallback }, baseRes);
}

function showDefaultDiff() {
  selectedBaseDoc = null;
  selectedBaseLabel = '';
  const eng = diffEng.value;
  const diffRes = getDefaultDiffsForEngine(eng);
  if (diffRes.schema_mismatch) {
    diffStatus.textContent = `目前比較基準：預設（${diffRes.schema_mismatch_message || '計算方式已更新，請以新版重新掃描作為基準'}）`;
  } else {
    const engText = eng ? `｜工具：${eng.toUpperCase()}` : '';
    diffStatus.textContent = `目前比較基準：預設（自動配對各主機最近一次歷史紀錄${engText}）。`;
  }
  renderDiffList(diffRes, DEFAULT_DIFF_EMPTY, diffRes.fallback);
}

function applyBaselineSummary(prevDoc, label, curDoc) {
  if (!prevDoc || typeof prevDoc !== 'object' || (!Array.isArray(prevDoc.active_keys) && !prevDoc.target_meta)) {
    diffStatus.textContent = '載入的檔案不是有效的 summary.json 格式。';
    diffBox.innerHTML = '<div class="note-box">無法解析這份 summary.json，請確認選擇的是 ucss-pack 產出的 summary.json。</div>';
    return;
  }
  const eng = diffEng.value;
  const diffRes = computeHostDiffs(curDoc, prevDoc, eng);
  const baseLabel = label || prevDoc.report_dir || '所選報告';
  if (diffRes.schema_mismatch) {
    diffStatus.textContent = `目前比較基準：${baseLabel}（${diffRes.schema_mismatch_message}）`;
    renderDiffList(diffRes, '', false);
    return;
  }
  const fallback = Boolean(eng && (!summaryHasEngines(curDoc) || !summaryHasEngines(prevDoc)));
  const engText = eng && !fallback ? `｜工具：${eng.toUpperCase()}` : '';
  diffStatus.textContent = `目前比較基準：${baseLabel}${prevDoc.generated_at ? `（${prevDoc.generated_at}）` : ''}${engText}`;
  renderDiffList(diffRes, `所選報告（${baseLabel}）中沒有與本次掃描相同識別碼的主機或映像，無法逐台配對比較。`, fallback);
}

showDefaultDiff();

if (window.location.protocol !== 'file:') {
  fetch('../index.json', { cache: 'no-store' })
    .then(r => { if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); })
    .then(list => {
      const items = Array.isArray(list) ? list : (list.reports || []);
      const others = items.filter(it => it && it.dir && it.dir !== DATA.report_dir);
      others.forEach(it => {
        const opt = document.createElement('option');
        opt.value = it.dir;
        const hcnt = Array.isArray(it.hosts) ? it.hosts.length : 0;
        const modeVal = normalizeScanMode(it);
        const modeTag = modeVal === 'offline' ? '[離線] ' : (modeVal === 'online' ? '[線上] ' : '');
        opt.textContent = `${modeTag}${it.dir}（${it.generated_at || '-'}｜${hcnt} 台｜待修 ${it.active_count ?? '-'}）`;
        diffSelect.appendChild(opt);
      });
    })
    .catch(() => {
      diffSelect.disabled = true;
      diffStatus.textContent = '無法讀取 ../index.json，可使用右側選擇 summary.json 檔案手動比較。';
    });
} else {
  diffSelect.disabled = true;
  diffCurWrap.style.display = '';
  diffStatus.textContent = '目前為單檔離線檢視（file://），預設顯示自動配對結果；若要比較其他報告，請改用「4) 網頁預覽」（HTTP）或於下方同時載入本次與基準 summary.json。';
}

diffSelect.addEventListener('change', () => {
  const dir = diffSelect.value;
  diffFile.value = '';
  if (!dir) {
    showDefaultDiff();
    return;
  }
  diffStatus.textContent = `正在讀取 ./summary.json 與 ${dir}/summary.json ...`;
  Promise.all([
    getCurSummary(),
    fetch(`../${encodeURIComponent(dir)}/summary.json`, { cache: 'no-store' }).then(r => {
      if (!r.ok) throw new Error('HTTP ' + r.status);
      return r.json();
    }),
  ])
    .then(([curDoc, baseDoc]) => {
      selectedBaseDoc = baseDoc;
      selectedBaseLabel = dir;
      applyBaselineSummary(baseDoc, dir, curDoc);
    })
    .catch(err => {
      diffStatus.textContent = `讀取 summary.json 失敗（${err.message}）。請改用「4) 網頁預覽」（HTTP）開啟，或手動載入本次與基準 summary.json。`;
      diffCurWrap.style.display = '';
    });
});

diffFile.addEventListener('change', () => {
  const file = diffFile.files && diffFile.files[0];
  if (!file) return;
  diffSelect.value = '';
  const reader = new FileReader();
  reader.onload = () => {
    try {
      const baseDoc = JSON.parse(String(reader.result || ''));
      selectedBaseDoc = baseDoc;
      selectedBaseLabel = file.name;
      if (cachedCurSummary) {
        applyBaselineSummary(baseDoc, file.name, cachedCurSummary);
      } else {
        getCurSummary()
          .then(curDoc => applyBaselineSummary(baseDoc, file.name, curDoc))
          .catch(() => {
            diffCurWrap.style.display = '';
            diffStatus.textContent = '因 file:// CORS 限制無法自動讀取 ./summary.json，請改用「4) 網頁預覽」（HTTP）開啟，或在下方載入本次 summary.json。';
            diffBox.innerHTML = '<div class="note-box">已讀入基準檔案（' + esc(file.name) + '）。因瀏覽器 file:// 安全限制無法讀取同目錄的 ./summary.json，請改用「4) 網頁預覽」HTTP 模式，或使用下方「載入本次 summary.json」完成比較。</div>';
          });
      }
    } catch (e) {
      diffStatus.textContent = `檔案格式錯誤（${file.name}）：${e.message}`;
      diffBox.innerHTML = '<div class="note-box">JSON 解析失敗，請確認選擇的是有效的 summary.json 檔案。</div>';
    }
  };
  reader.readAsText(file, 'utf-8');
});

diffCurFile.addEventListener('change', () => {
  const file = diffCurFile.files && diffCurFile.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => {
    try {
      const curDoc = JSON.parse(String(reader.result || ''));
      if (!curDoc || typeof curDoc !== 'object' || (!Array.isArray(curDoc.active_keys) && !curDoc.target_meta)) {
        diffStatus.textContent = `檔案格式錯誤（${file.name}）：不是有效的 summary.json。`;
        return;
      }
      cachedCurSummary = curDoc;
      if (selectedBaseDoc) {
        applyBaselineSummary(selectedBaseDoc, selectedBaseLabel, cachedCurSummary);
      } else {
        diffStatus.textContent = `已載入本次 summary.json（${file.name}），請再選擇上方的「基準 summary.json」。`;
      }
    } catch (e) {
      diffStatus.textContent = `檔案格式錯誤（${file.name}）：${e.message}`;
    }
  };
  reader.readAsText(file, 'utf-8');
});

diffEng.addEventListener('change', () => {
  if (selectedBaseDoc && cachedCurSummary) {
    applyBaselineSummary(selectedBaseDoc, selectedBaseLabel, cachedCurSummary);
  } else {
    showDefaultDiff();
  }
});

diffReset.addEventListener('click', () => {
  diffSelect.value = '';
  diffFile.value = '';
  diffCurFile.value = '';
  diffEng.value = '';
  showDefaultDiff();
});
</script>
</body>
</html>"""
    html_doc = html_template.replace("__REPORT_VERSION__", REPORT_VERSION).replace("__SCHEMA_VERSION__", str(SCHEMA_VERSION)).replace("__PAYLOAD__", payload)
    html_path = os.path.join(report_dir, "report.html")
    _atomic_write(html_path, lambda f: f.write(html_doc))
    print(f"REPORT_OK: {html_path}")
    print(f"CSV_OK: {csv_path}")
    print(f"SUMMARY_OK: active={len(active_rows)} high_fixable={len(high_fixable)} consensus3={consensus_3} excepted={exc_hit_count} matched_hosts={len(host_diffs)}")


def cmd_diff(base_summary_path: str, new_summary_path: str, out_dir: str):
    os.makedirs(out_dir, exist_ok=True)
    b = load_json_safe(base_summary_path)
    n = load_json_safe(new_summary_path)
    if not b or not n:
        print("DIFF_ERROR: missing summary.json", file=sys.stderr)
        sys.exit(1)

    csv_path = os.path.join(out_dir, "diff.csv")
    html_path = os.path.join(out_dir, "diff.html")

    if b.get("schema_version") != SCHEMA_VERSION or n.get("schema_version") != SCHEMA_VERSION:
        def _write_mismatch_csv(f):
            w = csv.writer(f)
            w.writerow(["Status", "Target", "CVE/ID", "Package", "Severity", "Fixed", "ExceptionStatus", "ExceptionReason"])

        _atomic_write(csv_path, _write_mismatch_csv, encoding="utf-8-sig", newline="")
        mismatch_html = f"""<!doctype html><html lang="zh-Hant"><head><meta charset="utf-8"><title>掃描差異報告</title>
<style>body{{font-family:'Ubuntu','Noto Sans TC',system-ui,sans-serif;background:#F5F5F5;margin:0;color:#1A1A1A}}
header{{background:#2C001E;color:#fff;padding:18px 24px}} main{{max-width:1100px;margin:20px auto;padding:0 16px}}
.card{{background:#fff;border:1px solid #DEDEDE;border-radius:8px;padding:16px;margin-bottom:16px}}
.note-box{{background:#FDE8EA;border-left:4px solid #C7162B;color:#9E1122;padding:12px 14px;font-size:14px;font-weight:600;border-radius:4px}}</style></head>
<body><header><h1 style="margin:0;font-size:19px">兩次掃描差異比較</h1>
<div style="font-size:12px;opacity:.85">基準：{html.escape(str(b.get('report_dir')))} → 最新：{html.escape(str(n.get('report_dir')))}｜{now_tpe()}</div></header>
<main><div class="card"><div class="note-box">{html.escape(SCHEMA_MISMATCH_MSG)}</div></div></main></body></html>"""
        _atomic_write(html_path, lambda f: f.write(mismatch_html))
        print(f"DIFF_SCHEMA_MISMATCH: schema_mismatch=True html={html_path} csv={csv_path}")
        return

    bs = set(b.get("active_keys") or [])
    ns = set(n.get("active_keys") or [])
    has_exc_diff = isinstance(b.get("excepted_keys"), list) and isinstance(n.get("excepted_keys"), list)
    if has_exc_diff:
        be = set(b.get("excepted_keys") or [])
        ne = set(n.get("excepted_keys") or [])
        reentered = sorted((ns - bs) & be)
        newly_excepted = sorted((bs - ns) & ne)
        added = sorted(ns - bs - be)
        resolved = sorted(bs - ns - ne)
    else:
        reentered = []
        newly_excepted = []
        added = sorted(ns - bs)
        resolved = sorted(bs - ns)
    persisted = sorted(bs & ns)

    b_key_meta = b.get("key_meta") or {}
    n_key_meta = n.get("key_meta") or {}
    b_exc_meta = _merge_meta_dicts(b.get("excepted_meta"), b_key_meta)
    n_exc_meta = _merge_meta_dicts(n.get("excepted_meta"), n_key_meta)

    def _lookup_meta(k: str, primary: dict, fallback: dict = None) -> dict:
        m = dict((primary or {}).get(k) or {})
        if fallback and k in fallback:
            fb = fallback[k] or {}
            for fld in ("target", "id", "package", "pkg_key", "severity", "fixed", "fixed_version", "exception_status", "exception_reason"):
                if not m.get(fld) and fb.get(fld):
                    m[fld] = fb[fld]
        return m

    csv_path = os.path.join(out_dir, "diff.csv")

    def _write_diff_csv(f):
        w = csv.writer(f)
        w.writerow(["Status", "Target", "CVE/ID", "Package", "Severity", "Fixed", "ExceptionStatus", "ExceptionReason"])
        spec = (
            ("ADDED", added, n_key_meta, None),
            ("REENTERED_FROM_EXCEPTION", reentered, n_key_meta, b_exc_meta),
            ("RESOLVED", resolved, b_key_meta, None),
            ("NEWLY_EXCEPTED", newly_excepted, n_exc_meta, b_key_meta),
            ("PERSISTED", persisted, n_key_meta, None),
        )
        for status, keys, primary, fallback in spec:
            for k in keys:
                m = _lookup_meta(k, primary, fallback)
                w.writerow([
                    csv_safe(status), csv_safe(m.get("target", "")), csv_safe(m.get("id", "")),
                    csv_safe(m.get("package", "")), csv_safe(m.get("severity", "")),
                    "yes" if m.get("fixed") else "no",
                    csv_safe(m.get("exception_status", "")), csv_safe(m.get("exception_reason", "")),
                ])

    _atomic_write(csv_path, _write_diff_csv, encoding="utf-8-sig", newline="")

    def rows_html(keys, primary, label, color, fallback=None, with_reason=False):
        if not keys:
            return ""
        out = []
        for k in keys[:300]:
            m = _lookup_meta(k, primary, fallback)
            extra = ""
            if with_reason:
                rsn = "：".join(x for x in (m.get("exception_status", ""), m.get("exception_reason", "")) if x) or "-"
                extra = f"<td>{html.escape(rsn)}</td>"
            out.append(
                f"<tr><td><span class='pill' style='background:{color}'>{label}</span></td>"
                f"<td>{html.escape(m.get('target',''))}</td>"
                f"<td style='font-family:monospace'>{html.escape(m.get('id',''))}</td>"
                f"<td style='font-family:monospace'>{html.escape(m.get('package',''))}</td>"
                f"<td>{html.escape(m.get('severity',''))}</td>{extra}</tr>"
            )
        return "".join(out)

    body_rows = rows_html(resolved, b_key_meta, "已解決", "#0E8420") + rows_html(added, n_key_meta, "新增", "#C7162B")
    if not body_rows:
        body_rows = "<tr><td colspan='5'>兩次掃描沒有新增或已解決項目。</td></tr>"

    exc_notice = "" if has_exc_diff else (
        "<div class='note-box'>基準或本次報告缺少例外明細資料，無法區分例外新增或失效造成的變動。</div>"
    )
    b_has_canonical = summary_has_canonical_index(b)
    n_has_canonical = summary_has_canonical_index(n)
    canonical_diff_msg = build_canonical_diff_notice(b_has_canonical, n_has_canonical)
    canonical_notice = (
        f"<div class='note-box'><strong>⚠ {html.escape(canonical_diff_msg)}</strong></div>"
        if canonical_diff_msg else ""
    )
    mode_diff_msg = build_scan_mode_diff_notice(n, b)
    mode_notice = (
        f"<div class='note-box'><strong>⚠ {html.escape(mode_diff_msg)}</strong></div>"
        if mode_diff_msg else ""
    )
    extra_kpis = ""
    if reentered:
        extra_kpis += f"<div class='kpi'><div class='val' style='color:#B07A00'>+{len(reentered)}</div><div>例外失效，重新列入</div></div>"
    if newly_excepted:
        extra_kpis += f"<div class='kpi'><div class='val' style='color:#666'>{len(newly_excepted)}</div><div>已設例外</div></div>"

    reentered_section = ""
    if reentered:
        re_rows = rows_html(reentered, n_key_meta, "例外失效，重新列入", "#B07A00", fallback=b_exc_meta, with_reason=True)
        reentered_section = (
            f"<div class='card'><h2 style='margin-top:0;font-size:16px'>"
            f"<span class='pill' style='background:#B07A00;margin-right:8px'>例外失效，重新列入</span>"
            f"共 {len(reentered)} 筆</h2>"
            f"<table><thead><tr><th>狀態</th><th>主機</th><th>CVE／編號</th><th>套件</th><th>嚴重度</th><th>原因／狀態</th></tr></thead>"
            f"<tbody>{re_rows}</tbody></table></div>"
        )

    newly_exc_section = ""
    if newly_excepted:
        ne_rows = rows_html(newly_excepted, n_exc_meta, "已設例外", "#666", fallback=b_key_meta, with_reason=True)
        newly_exc_section = (
            f"<div class='card'><h2 style='margin-top:0;font-size:16px'>"
            f"<span class='pill' style='background:#666;margin-right:8px'>已設例外</span>"
            f"共 {len(newly_excepted)} 筆</h2>"
            f"<table><thead><tr><th>狀態</th><th>主機</th><th>CVE／編號</th><th>套件</th><th>嚴重度</th><th>例外原因</th></tr></thead>"
            f"<tbody>{ne_rows}</tbody></table></div>"
        )

    html_path = os.path.join(out_dir, "diff.html")
    diff_html_doc = f"""<!doctype html><html lang="zh-Hant"><head><meta charset="utf-8"><title>掃描差異報告</title>
<style>body{{font-family:'Ubuntu','Noto Sans TC',system-ui,sans-serif;background:#F5F5F5;margin:0;color:#1A1A1A}}
header{{background:#2C001E;color:#fff;padding:18px 24px}} main{{max-width:1100px;margin:20px auto;padding:0 16px}}
.card{{background:#fff;border:1px solid #DEDEDE;border-radius:8px;padding:16px;margin-bottom:16px}}
.kpis{{display:flex;gap:14px;flex-wrap:wrap}} .kpi{{flex:1;min-width:160px;background:#F5F5F5;border:1px solid #DEDEDE;border-radius:6px;padding:12px}}
.val{{font-size:26px;font-weight:700}} table{{width:100%;border-collapse:collapse;font-size:13px}} th,td{{padding:7px 8px;border-bottom:1px solid #EAEAEA;text-align:left}}
.pill{{display:inline-block;font-size:11px;padding:2px 8px;border-radius:999px;color:#fff;font-weight:600;white-space:nowrap}}
.note-box{{background:#FFF6E5;border-left:4px solid #B07A00;padding:9px 12px;font-size:13px;margin-bottom:14px;border-radius:4px}}</style></head>
<body><header><h1 style="margin:0;font-size:19px">兩次掃描差異比較</h1>
<div style="font-size:12px;opacity:.85">基準：{html.escape(str(b.get('report_dir')))} → 最新：{html.escape(str(n.get('report_dir')))}｜{now_tpe()}</div></header>
<main>{mode_notice}{canonical_notice}{exc_notice}<div class="card"><div class="kpis">
<div class="kpi"><div class="val" style="color:#0E8420">-{len(resolved)}</div><div>已解決</div></div>
<div class="kpi"><div class="val" style="color:#C7162B">+{len(added)}</div><div>新增</div></div>
<div class="kpi"><div class="val" style="color:#5E2750">{len(persisted)}</div><div>持續存在</div></div>
{extra_kpis}
</div></div>
<div class="card"><h2 style="margin-top:0;font-size:16px">差異明細（各顯示前 300 筆，完整內容請開 diff.csv）</h2>
<table><thead><tr><th>狀態</th><th>主機</th><th>CVE／編號</th><th>套件</th><th>嚴重度</th></tr></thead>
<tbody>{body_rows}</tbody></table></div>{reentered_section}{newly_exc_section}</main></body></html>"""
    _atomic_write(html_path, lambda f: f.write(diff_html_doc))
    if mode_diff_msg:
        print(f"DIFF_MODE_NOTICE: {mode_diff_msg}")
    if canonical_diff_msg:
        print(f"DIFF_CANONICAL_NOTICE: {canonical_diff_msg}")
    print(f"DIFF_OK: added={len(added)} resolved={len(resolved)} persisted={len(persisted)} reentered={len(reentered)} newly_excepted={len(newly_excepted)} html={html_path} csv={csv_path}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: report_gen.py report <report_dir> <exceptions.json> [prev_summary_or_reports_root] [--ubuntu-db PATH] | diff <base_summary.json> <new_summary.json> <out_dir>", file=sys.stderr)
        sys.exit(2)
    if sys.argv[1] == "report":
        pos_args = []
        ubuntu_db_arg = ""
        raw_args = sys.argv[2:]
        i = 0
        while i < len(raw_args):
            arg = raw_args[i]
            if arg == "--ubuntu-db":
                if i + 1 >= len(raw_args):
                    print("ERROR: --ubuntu-db requires a path argument", file=sys.stderr)
                    sys.exit(2)
                ubuntu_db_arg = raw_args[i + 1]
                i += 2
            elif arg.startswith("--ubuntu-db="):
                ubuntu_db_arg = arg.split("=", 1)[1]
                i += 1
            else:
                pos_args.append(arg)
                i += 1
        if not pos_args:
            print("Usage: report_gen.py report <report_dir> <exceptions.json> [prev_summary_or_reports_root] [--ubuntu-db PATH]", file=sys.stderr)
            sys.exit(2)
        cmd_report(
            pos_args[0],
            pos_args[1] if len(pos_args) > 1 else "",
            pos_args[2] if len(pos_args) > 2 else "",
            ubuntu_db=ubuntu_db_arg,
        )
    elif sys.argv[1] == "diff":
        cmd_diff(sys.argv[2], sys.argv[3], sys.argv[4])
    else:
        print(f"Unknown command: {sys.argv[1]}", file=sys.stderr)
        sys.exit(2)
