#!/usr/bin/env python3
"""
ucss-pack — ubuntu_status.py
Canonical Ubuntu OSV official vulnerability status indexer & offline lookup.
Pure Python standard library only.
- Downloads https://security-metadata.canonical.com/osv/osv-all.tar.xz (or reads --from-tar),
  indexes osv/cve/**/*.json into an atomic SQLite cache (cache/ubuntu/status.sqlite).
- Pure offline read-only lookup by exact Canonical ecosystem + source package + CVE.
- Dynamic Ubuntu release support/EOL evaluation from data/ubuntu_releases.json.
"""
import argparse
import json
import os
import re
import sqlite3
import sys
import tarfile
import tempfile
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

OSV_URL = "https://security-metadata.canonical.com/osv/osv-all.tar.xz"
TZ_TPE = timezone(timedelta(hours=8))
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_RELEASES_PATH = os.path.join(SCRIPT_DIR, "data", "ubuntu_releases.json")
_UBUNTU_VER_RE = re.compile(r"(?<!\d)(\d{2}\.\d{2})(?:\.\d+)?(?!\d)")


def default_db_path() -> str:
    env_db = os.environ.get("UCSS_UBUNTU_DB", "").strip()
    if env_db:
        return os.path.abspath(env_db)
    cdir = os.environ.get("SCANPACK_CACHE_DIR", "").strip() or os.path.join(SCRIPT_DIR, "cache")
    return os.path.join(os.path.abspath(cdir), "ubuntu", "status.sqlite")


def load_ubuntu_releases(releases_path: str = "") -> dict:
    path = os.path.abspath(releases_path or DEFAULT_RELEASES_PATH)
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            doc = json.load(f)
    except (OSError, json.JSONDecodeError, ValueError):
        return {}
    if isinstance(doc, dict) and isinstance(doc.get("releases"), dict):
        return doc["releases"]
    return {}


def normalize_ubuntu_release(raw: str) -> str:
    s = (raw or "").strip()
    if not s:
        return ""
    m = _UBUNTU_VER_RE.search(s)
    if m:
        return m.group(1)
    return ""


def release_to_ecosystems(release: str, releases_data: dict = None) -> tuple:
    """Return exact Canonical OSV ecosystems for an Ubuntu release, or () if unknown."""
    rel = normalize_ubuntu_release(release)
    if not rel:
        return ()
    rels = releases_data if isinstance(releases_data, dict) else load_ubuntu_releases()
    info = rels.get(rel)
    if not isinstance(info, dict):
        return ()
    if info.get("lts"):
        return (f"Ubuntu:{rel}:LTS", f"Ubuntu:Pro:{rel}:LTS")
    return (f"Ubuntu:{rel}", f"Ubuntu:Pro:{rel}")


def compute_ubuntu_support(release: str, today_str: str = "", releases_path: str = "", releases_data: dict = None) -> dict:
    """Compute Ubuntu support status and EOL dynamically from data/ubuntu_releases.json."""
    rel = normalize_ubuntu_release(release)
    rels = releases_data if isinstance(releases_data, dict) else load_ubuntu_releases(releases_path)
    ref_today = (today_str or "").strip() or datetime.now(TZ_TPE).strftime("%Y-%m-%d")

    if not rel or rel not in rels or not isinstance(rels.get(rel), dict):
        return {
            "known": False,
            "release": rel,
            "lts": False,
            "status": "unknown",
            "eol": False,
            "eol_note": "未確認（無法辨識 Ubuntu 版本或不在支援週期表內）",
            "standard_eol": "",
            "esm_eol": "",
            "legacy_eol": "",
        }

    info = rels[rel]
    is_lts = bool(info.get("lts"))
    std_eol = str(info.get("standard_eol") or "").strip()
    esm_eol = str(info.get("esm_eol") or "").strip()
    legacy_eol = str(info.get("legacy_eol") or "").strip()

    if std_eol and ref_today <= std_eol:
        note = f"標準支援期內（標準支援至 {std_eol}" + (f"，ESM 至 {esm_eol}" if esm_eol else "") + "）"
        return {
            "known": True,
            "release": rel,
            "lts": is_lts,
            "status": "standard",
            "eol": False,
            "eol_note": note,
            "standard_eol": std_eol,
            "esm_eol": esm_eol,
            "legacy_eol": legacy_eol,
        }

    if esm_eol and ref_today <= esm_eol:
        return {
            "known": True,
            "release": rel,
            "lts": is_lts,
            "status": "esm",
            "eol": True,
            "eol_note": f"已過標準支援（{std_eol}），目前處於 Ubuntu Pro ESM 期間（至 {esm_eol}）",
            "standard_eol": std_eol,
            "esm_eol": esm_eol,
            "legacy_eol": legacy_eol,
        }

    if legacy_eol and ref_today <= legacy_eol:
        return {
            "known": True,
            "release": rel,
            "lts": is_lts,
            "status": "legacy",
            "eol": True,
            "eol_note": f"已過標準支援（{std_eol}）與 ESM（{esm_eol}），目前僅 Legacy Support（至 {legacy_eol}），建議規劃升級",
            "standard_eol": std_eol,
            "esm_eol": esm_eol,
            "legacy_eol": legacy_eol,
        }

    end_detail = f"標準支援至 {std_eol}" + (f"，ESM 至 {esm_eol}" if esm_eol else "") + (f"，Legacy 至 {legacy_eol}" if legacy_eol else "")
    return {
        "known": True,
        "release": rel,
        "lts": is_lts,
        "status": "eol",
        "eol": True,
        "eol_note": f"已過支援期限（{end_detail}），已無安全更新，請立即升級",
        "standard_eol": std_eol,
        "esm_eol": esm_eol,
        "legacy_eol": legacy_eol,
    }


def _extract_cves(doc: dict) -> list:
    cves = []
    seen = set()
    for u in doc.get("upstream") or []:
        if isinstance(u, str):
            cu = u.strip().upper()
            if cu.startswith("CVE-") and cu not in seen:
                seen.add(cu)
                cves.append(cu)
    if not cves:
        did = str(doc.get("id") or "").strip().upper()
        if did.startswith("UBUNTU-CVE-"):
            did = did[len("UBUNTU-"):]
        if did:
            cves.append(did)
    return cves


_UBUNTU_PRIORITY_MAP = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "negligible": "LOW",
}
_PRIORITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


def normalize_ubuntu_priority(raw: str) -> str:
    """Normalize Canonical ubuntu_priority to CRITICAL/HIGH/MEDIUM/LOW, or '' if empty/untriaged."""
    key = str(raw or "").strip().lower()
    return _UBUNTU_PRIORITY_MAP.get(key, "")


def _extract_ubuntu_priority(doc: dict) -> str:
    for item in doc.get("severity") or []:
        if not isinstance(item, dict):
            continue
        if str(item.get("type") or "").strip().lower() == "ubuntu":
            return str(item.get("score") or "").strip().lower()
    return ""


def _extract_affected_rows(doc: dict) -> list:
    cves = _extract_cves(doc)
    if not cves:
        return []
    modified = str(doc.get("modified") or "").strip()
    priority = _extract_ubuntu_priority(doc)
    rows = []
    seen_tuples = set()
    for aff in doc.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        pkg = aff.get("package") or {}
        if not isinstance(pkg, dict):
            continue
        eco = str(pkg.get("ecosystem") or "").strip()
        src = str(pkg.get("name") or "").strip()
        if not eco or not src:
            continue
        eco_spec = aff.get("ecosystem_specific") or {}
        avail = str(eco_spec.get("availability") or "").strip() if isinstance(eco_spec, dict) else ""

        fixed_versions = []
        for rng in aff.get("ranges") or []:
            if not isinstance(rng, dict):
                continue
            for ev in rng.get("events") or []:
                if not isinstance(ev, dict):
                    continue
                fv = str(ev.get("fixed") or "").strip()
                if fv and fv not in fixed_versions:
                    fixed_versions.append(fv)

        targets = fixed_versions if fixed_versions else [""]
        for cve in cves:
            for fv in targets:
                t = (cve, eco, src, fv, avail, priority, modified)
                dedup_k = (cve, eco, src, fv)
                if dedup_k not in seen_tuples:
                    seen_tuples.add(dedup_k)
                    rows.append(t)
    return rows


def _download_https_tar(url: str, dest_dir: str, timeout: int = 180) -> str:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() != "https":
        raise ValueError(f"Only HTTPS URLs are permitted for OSV download, got: {url!r}")
    fd, tmp_tar = tempfile.mkstemp(prefix=".tmp_osv_dl_", suffix=".tar.xz", dir=dest_dir)
    os.close(fd)
    try:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "ucss-pack/ubuntu-status"},
        )
        total_bytes = 0
        with urllib.request.urlopen(req, timeout=timeout) as resp, open(tmp_tar, "wb") as out_f:
            while True:
                chunk = resp.read(262144)
                if not chunk:
                    break
                out_f.write(chunk)
                total_bytes += len(chunk)
        if total_bytes <= 0:
            raise RuntimeError(f"Downloaded empty archive from {url}")
        return tmp_tar
    except Exception:
        try:
            os.unlink(tmp_tar)
        except OSError:
            pass
        raise


def _cleanup_sqlite_files(path: str):
    for suffix in ("", "-wal", "-shm", "-journal"):
        p = path + suffix
        if os.path.exists(p):
            try:
                os.unlink(p)
            except OSError:
                pass


def update(db_path: str = "", url: str = OSV_URL, from_tar: str = None, timeout: int = 180) -> dict:
    """Download/read Canonical OSV tar archive, validate & index osv/cve/*.json, and atomically replace db_path."""
    abs_db = os.path.abspath(db_path or default_db_path())
    db_dir = os.path.dirname(abs_db)
    os.makedirs(db_dir, exist_ok=True)

    downloaded_tar = None
    if from_tar:
        tar_path = os.path.abspath(from_tar)
        if not os.path.isfile(tar_path):
            raise FileNotFoundError(f"OSV archive not found: {tar_path}")
        source_label = url or OSV_URL
    else:
        downloaded_tar = _download_https_tar(url or OSV_URL, db_dir, timeout=timeout)
        tar_path = downloaded_tar
        source_label = url or OSV_URL

    fd, tmp_db = tempfile.mkstemp(prefix=".tmp_status_", suffix=".sqlite", dir=db_dir)
    os.close(fd)

    conn = None
    try:
        tar_size_bytes = os.path.getsize(tar_path)
        if tar_size_bytes <= 0:
            raise RuntimeError(f"OSV archive is empty: {tar_path}")

        conn = sqlite3.connect(tmp_db)
        conn.execute("PRAGMA journal_mode=OFF;")
        conn.execute("PRAGMA synchronous=OFF;")
        conn.execute("PRAGMA temp_store=MEMORY;")
        conn.execute(
            """
            CREATE TABLE osv_records (
                cve TEXT NOT NULL,
                ecosystem TEXT NOT NULL,
                source TEXT NOT NULL,
                fixed TEXT NOT NULL,
                availability TEXT NOT NULL,
                ubuntu_priority TEXT NOT NULL,
                modified TEXT NOT NULL
            );
            """
        )
        conn.execute(
            """
            CREATE TABLE meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            """
        )

        cve_files_count = 0
        rows_count = 0
        max_modified = ""
        batch = []

        with tarfile.open(tar_path, mode="r:*") as tf:
            for member in tf:
                if not member.isfile():
                    continue
                norm_name = member.name.lstrip("./")
                if not (norm_name.startswith("osv/cve/") and norm_name.endswith(".json")):
                    continue
                fobj = tf.extractfile(member)
                if fobj is None:
                    raise RuntimeError(f"Failed to read tar member: {member.name}")
                raw_bytes = fobj.read()
                doc = json.loads(raw_bytes.decode("utf-8"))
                if not isinstance(doc, dict):
                    raise ValueError(f"OSV JSON root must be an object: {member.name}")
                cve_files_count += 1
                mod = str(doc.get("modified") or "").strip()
                if mod and mod > max_modified:
                    max_modified = mod
                extracted = _extract_affected_rows(doc)
                if extracted:
                    batch.extend(extracted)
                    rows_count += len(extracted)
                if len(batch) >= 10000:
                    conn.executemany(
                        "INSERT INTO osv_records (cve, ecosystem, source, fixed, availability, ubuntu_priority, modified) VALUES (?, ?, ?, ?, ?, ?, ?);",
                        batch,
                    )
                    batch.clear()

        if batch:
            conn.executemany(
                "INSERT INTO osv_records (cve, ecosystem, source, fixed, availability, ubuntu_priority, modified) VALUES (?, ?, ?, ?, ?, ?, ?);",
                batch,
            )
            batch.clear()

        if cve_files_count <= 0 or rows_count <= 0:
            raise RuntimeError(
                f"OSV archive yielded invalid counts (cve_files={cve_files_count}, rows={rows_count})"
            )

        conn.execute("CREATE INDEX idx_osv_lookup ON osv_records (cve, ecosystem, source);")

        now_dt = datetime.now(TZ_TPE)
        updated_at = now_dt.strftime("%Y-%m-%d %H:%M:%S CST (+0800)")
        data_date = max_modified[:10] if re.match(r"^\d{4}-\d{2}-\d{2}", max_modified) else now_dt.strftime("%Y-%m-%d")

        meta_rows = [
            ("source_url", source_label),
            ("updated_at", updated_at),
            ("data_date", data_date),
            ("max_modified", max_modified),
            ("cve_files_count", str(cve_files_count)),
            ("rows_count", str(rows_count)),
            ("tar_size_bytes", str(tar_size_bytes)),
        ]
        conn.executemany("INSERT INTO meta (key, value) VALUES (?, ?);", meta_rows)
        conn.commit()
        conn.execute("PRAGMA journal_mode=DELETE;")
        conn.close()
        conn = None

        # Verify written SQLite database before atomic replacement
        verify_uri = f"file:{urllib.parse.quote(tmp_db, safe='/')}?mode=ro"
        vconn = sqlite3.connect(verify_uri, uri=True)
        try:
            actual_rows = vconn.execute("SELECT COUNT(*) FROM osv_records;").fetchone()[0]
            if actual_rows <= 0:
                raise RuntimeError("Verified SQLite database has 0 rows")
        finally:
            vconn.close()

        os.replace(tmp_db, abs_db)
        return {
            "db_path": abs_db,
            "source_url": source_label,
            "updated_at": updated_at,
            "data_date": data_date,
            "max_modified": max_modified,
            "cve_files_count": cve_files_count,
            "rows_count": rows_count,
            "tar_size_bytes": tar_size_bytes,
        }
    except Exception:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        _cleanup_sqlite_files(tmp_db)
        raise
    finally:
        if downloaded_tar and os.path.exists(downloaded_tar):
            try:
                os.unlink(downloaded_tar)
            except OSError:
                pass


class UbuntuStatusDB:
    """Pure offline read-only query interface over cache/ubuntu/status.sqlite."""

    def __init__(self, db_path: str = "", releases_path: str = ""):
        self.db_path = os.path.abspath(db_path or default_db_path())
        self.releases_path = os.path.abspath(releases_path or DEFAULT_RELEASES_PATH)
        self._releases = load_ubuntu_releases(self.releases_path)
        self._conn = None
        self._meta = {}
        self.available = False
        self.corrupted = False
        self.error = ""
        self._open()

    def _open(self):
        if not os.path.isfile(self.db_path) or os.path.getsize(self.db_path) <= 0:
            self.error = "missing"
            self.corrupted = False
            return
        try:
            uri = f"file:{urllib.parse.quote(self.db_path, safe='/')}?mode=ro"
            conn = sqlite3.connect(uri, uri=True)
            conn.row_factory = sqlite3.Row
            meta = {}
            for row in conn.execute("SELECT key, value FROM meta;"):
                meta[str(row["key"])] = str(row["value"])
            cnt = int(meta.get("rows_count") or 0)
            if cnt <= 0:
                cnt = conn.execute("SELECT COUNT(*) FROM osv_records;").fetchone()[0]
            if cnt <= 0:
                conn.close()
                self.error = "empty"
                self.corrupted = True
                return
            self._conn = conn
            self._meta = meta
            self.available = True
            self.corrupted = False
            self.error = ""
        except Exception as exc:
            if self._conn is not None:
                try:
                    self._conn.close()
                except Exception:
                    pass
                self._conn = None
            self.available = False
            self.corrupted = True
            self.error = str(exc)

    def is_available(self) -> bool:
        return bool(self.available and self._conn is not None)

    def get_meta(self) -> dict:
        return dict(self._meta)

    def release_to_ecosystems(self, release: str) -> tuple:
        return release_to_ecosystems(release, releases_data=self._releases)

    def lookup(self, release: str, source: str, cve: str) -> list:
        """Lookup exact Canonical OSV records for (release, source_package, cve). Pure offline."""
        if not self.is_available():
            return []
        ecos = self.release_to_ecosystems(release)
        if not ecos:
            return []
        src = (source or "").strip().lower()
        cid = (cve or "").strip().upper()
        if cid.startswith("UBUNTU-CVE-"):
            cid = cid[len("UBUNTU-"):]
        if not src or not cid:
            return []
        placeholders = ",".join("?" for _ in ecos)
        sql = (
            f"SELECT cve, ecosystem, source, fixed, availability, ubuntu_priority, modified "
            f"FROM osv_records WHERE cve = ? AND source = ? AND ecosystem IN ({placeholders});"
        )
        try:
            cur = self._conn.execute(sql, (cid, src, *ecos))
            out = []
            for r in cur:
                out.append({
                    "cve": r["cve"],
                    "ecosystem": r["ecosystem"],
                    "source": r["source"],
                    "fixed": r["fixed"],
                    "availability": r["availability"],
                    "ubuntu_priority": r["ubuntu_priority"],
                    "modified": r["modified"],
                })
            return out
        except sqlite3.DatabaseError as exc:
            self.corrupted = True
            self.available = False
            self.error = str(exc)
            raise

    def _pick_valid_priority(self, rows) -> str:
        best = ""
        best_rank = 0
        for r in rows:
            prio = normalize_ubuntu_priority(r["ubuntu_priority"])
            rank = _PRIORITY_RANK.get(prio, 0)
            if rank > best_rank:
                best = prio
                best_rank = rank
        return best

    def lookup_ubuntu_priority(self, release: str, source: str, cve: str) -> str:
        """Lookup Canonical ubuntu_priority with 3-tier fallback. Pure offline read-only.
        1) (release, source_package, cve)
        2) same release + cve
        3) any Ubuntu release + cve
        Returns CRITICAL/HIGH/MEDIUM/LOW, or '' if missing/empty/untriaged (never 'UNKNOWN').
        """
        if not self.is_available():
            return ""
        cid = (cve or "").strip().upper()
        if cid.startswith("UBUNTU-CVE-"):
            cid = cid[len("UBUNTU-"):]
        if not cid:
            return ""
        src = (source or "").strip().lower()
        ecos = self.release_to_ecosystems(release)
        try:
            if ecos and src:
                placeholders = ",".join("?" for _ in ecos)
                sql1 = (
                    f"SELECT DISTINCT ubuntu_priority FROM osv_records "
                    f"WHERE cve = ? AND ecosystem IN ({placeholders}) AND source = ?;"
                )
                prio = self._pick_valid_priority(self._conn.execute(sql1, (cid, *ecos, src)))
                if prio:
                    return prio

            if ecos:
                placeholders = ",".join("?" for _ in ecos)
                sql2 = (
                    f"SELECT DISTINCT ubuntu_priority FROM osv_records "
                    f"WHERE cve = ? AND ecosystem IN ({placeholders});"
                )
                prio = self._pick_valid_priority(self._conn.execute(sql2, (cid, *ecos)))
                if prio:
                    return prio

            sql3 = "SELECT DISTINCT ubuntu_priority FROM osv_records WHERE cve = ?;"
            return self._pick_valid_priority(self._conn.execute(sql3, (cid,)))
        except sqlite3.DatabaseError as exc:
            self.corrupted = True
            self.available = False
            self.error = str(exc)
            raise

    def close(self):
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None
            self.available = False

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()


def _main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Canonical Ubuntu OSV status indexer and offline lookup")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_upd = sub.add_parser("update", help="Download or load OSV tar.xz and rebuild SQLite index")
    p_upd.add_argument("--db", default="", help="Output SQLite path (default: cache/ubuntu/status.sqlite)")
    p_upd.add_argument("--url", default=OSV_URL, help="HTTPS URL for osv-all.tar.xz")
    p_upd.add_argument("--from-tar", default="", help="Read local tar/tar.xz archive instead of downloading")

    p_lkp = sub.add_parser("lookup", help="Offline lookup by Ubuntu release, source package, and CVE")
    p_lkp.add_argument("--release", required=True, help="Ubuntu release version (e.g. 20.04, 24.04)")
    p_lkp.add_argument("--source", required=True, help="Debian/Ubuntu source package name")
    p_lkp.add_argument("--cve", required=True, help="CVE ID (e.g. CVE-2023-50387)")
    p_lkp.add_argument("--db", default="", help="SQLite DB path")

    p_inf = sub.add_parser("info", help="Show SQLite index metadata")
    p_inf.add_argument("--db", default="", help="SQLite DB path")

    args = parser.parse_args(argv)
    if args.cmd == "update":
        try:
            res = update(
                db_path=args.db,
                url=args.url,
                from_tar=args.from_tar or None,
            )
        except Exception as exc:
            print(f"UBUNTU_STATUS_UPDATE_ERROR: {exc}", file=sys.stderr)
            return 1
        print(json.dumps({"ok": True, **res}, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "lookup":
        with UbuntuStatusDB(db_path=args.db) as db:
            if not db.is_available():
                print(json.dumps({"ok": False, "error": db.error or "unavailable", "records": []}, ensure_ascii=False))
                return 1
            try:
                recs = db.lookup(args.release, args.source, args.cve)
            except sqlite3.DatabaseError as exc:
                print(json.dumps({"ok": False, "error": str(exc), "records": []}, ensure_ascii=False))
                return 1
            print(json.dumps({
                "ok": True,
                "release": args.release,
                "ecosystems": list(db.release_to_ecosystems(args.release)),
                "source": args.source,
                "cve": args.cve,
                "records": recs,
            }, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "info":
        dbp = os.path.abspath(args.db or default_db_path())
        with UbuntuStatusDB(db_path=dbp) as db:
            print(json.dumps({
                "db_path": dbp,
                "available": db.is_available(),
                "error": db.error,
                "meta": db.get_meta(),
            }, ensure_ascii=False, indent=2))
        return 0 if os.path.isfile(dbp) else 1

    return 2


if __name__ == "__main__":
    sys.exit(_main())
