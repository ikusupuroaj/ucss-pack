#!/usr/bin/env python3
"""
ucss-pack v0.3.9 — web_console.py
Zero-dependency Python standard-library Web Console & REST API server.
- Binds 127.0.0.1:18473 by default (no auth required for loopback unless --token is set).
- Non-loopback bindings enforce Bearer/Cookie token authentication (auto-generated if omitted).
- Strict path traversal protection on /reports/* and /api/browse + /api/scan targets.
- Thread-safe JobManager with 500-line ring buffers, 30-job history, and write-job mutual exclusion.
"""
from __future__ import annotations

import argparse
import glob
import hmac
import ipaddress
import json
import math
import mimetypes
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from collections import deque
from datetime import datetime, timedelta, timezone
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import collector  # noqa: E402
import report_gen  # noqa: E402

CONSOLE_VERSION = "0.3.9"
TZ_TPE = timezone(timedelta(hours=8))
VALID_ENGINES = ("trivy", "grype", "osv")
VALID_CLEAN_TARGETS = ("work", "reports", "reports_keep", "cache", "incomplete")
VALID_EXCEPTION_STATUSES = ("risk_accepted", "not_affected", "false_positive", "in_triage")
SAFE_REPORT_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
WRITE_JOB_KINDS = frozenset({"self-update", "tools-update", "collect", "scan", "clean"})
COOKIE_NAME = "ucss_session"
SAFE_TOKEN_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"
LOOPBACK_TOKEN_LENGTH = 6
NON_LOOPBACK_TOKEN_LENGTH = 16
DEFAULT_SESSION_TTL_SECONDS = 43200.0
MAX_SESSIONS = 1024
MAX_LOG_LINES = 500
MAX_JOB_HISTORY = 30
AUTH_MAX_FAILURES = 5
AUTH_WINDOW_SECONDS = 60.0
AUTH_LOCKOUT_SECONDS = 60.0
REQUEST_TIMEOUT_SECONDS = 30.0
DOWNLOAD_WRITE_TIMEOUT_SECONDS = 300.0
STREAM_CHUNK_SIZE = 65536


class UnsupportedMediaTypeError(Exception):
    """Raised when a JSON endpoint receives a request body with non-JSON Content-Type."""


class AuthRateLimiter:
    """Thread-safe per-IP sliding-window rate limiter for token authentication."""

    def __init__(
        self,
        max_failures: int = AUTH_MAX_FAILURES,
        window_seconds: float = AUTH_WINDOW_SECONDS,
        lockout_seconds: float = AUTH_LOCKOUT_SECONDS,
    ) -> None:
        self._max_failures = max_failures
        self._window_seconds = window_seconds
        self._lockout_seconds = lockout_seconds
        self._lock = threading.Lock()
        self._failures: dict[str, deque[float]] = {}
        self._locked_until: dict[str, float] = {}

    def _prune_locked(self, now: float) -> None:
        expired_locks = [ip for ip, ts in self._locked_until.items() if now >= ts]
        for ip in expired_locks:
            self._locked_until.pop(ip, None)
        if len(self._failures) > 1024:
            cutoff = now - self._window_seconds
            stale_ips = [
                ip for ip, dq in self._failures.items()
                if not dq or dq[-1] < cutoff
            ]
            for ip in stale_ips:
                self._failures.pop(ip, None)

    def check_locked(self, ip: str) -> int:
        now = time.monotonic()
        with self._lock:
            until = self._locked_until.get(ip, 0.0)
            if now < until:
                return max(1, math.ceil(until - now))
            if ip in self._locked_until:
                self._locked_until.pop(ip, None)
            return 0

    def record_failure(self, ip: str) -> None:
        now = time.monotonic()
        cutoff = now - self._window_seconds
        with self._lock:
            self._prune_locked(now)
            dq = self._failures.setdefault(ip, deque())
            while dq and dq[0] < cutoff:
                dq.popleft()
            dq.append(now)
            if len(dq) >= self._max_failures:
                self._locked_until[ip] = now + self._lockout_seconds
                dq.clear()

    def reset(self, ip: str) -> None:
        with self._lock:
            self._failures.pop(ip, None)
            self._locked_until.pop(ip, None)


class SessionStore:
    """Thread-safe server-side session store with TTL expiration."""

    def __init__(self, ttl_seconds: float = DEFAULT_SESSION_TTL_SECONDS) -> None:
        self._ttl_seconds = float(ttl_seconds)
        self._lock = threading.Lock()
        self._sessions: dict[str, float] = {}

    def _prune_locked(self, now: float) -> None:
        expired = [sid for sid, exp in self._sessions.items() if now >= exp]
        for sid in expired:
            self._sessions.pop(sid, None)
        if len(self._sessions) >= MAX_SESSIONS:
            overflow = len(self._sessions) - MAX_SESSIONS + 1
            for sid, _exp in sorted(self._sessions.items(), key=lambda kv: kv[1])[:overflow]:
                self._sessions.pop(sid, None)

    def create_session(self) -> str:
        sid = secrets.token_urlsafe(32)
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            self._sessions[sid] = now + self._ttl_seconds
        return sid

    def validate_session(self, session_id: str) -> bool:
        sid = (session_id or "").strip()
        if not sid:
            return False
        now = time.monotonic()
        with self._lock:
            exp = self._sessions.get(sid)
            if exp is None:
                return False
            if now >= exp:
                self._sessions.pop(sid, None)
                return False
            return True

    def delete_session(self, session_id: str) -> None:
        sid = (session_id or "").strip()
        if not sid:
            return
        with self._lock:
            self._sessions.pop(sid, None)


def now_tpe_str() -> str:
    return datetime.now(TZ_TPE).strftime("%Y-%m-%d %H:%M:%S CST (+0800)")


def is_loopback_host(host: str) -> bool:
    raw = (host or "").strip()
    if not raw:
        return False
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1].strip()
    if raw.lower() == "localhost":
        return True
    addr_no_zone = raw.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(addr_no_zone)
    except ValueError:
        return False
    if ip.is_loopback:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped.is_loopback
    return False


def is_loopback_bind(bind_addr: str) -> bool:
    return is_loopback_host(bind_addr)


def generate_access_token(bind_addr: str) -> str:
    length = LOOPBACK_TOKEN_LENGTH if is_loopback_host(bind_addr) else NON_LOOPBACK_TOKEN_LENGTH
    return "".join(secrets.choice(SAFE_TOKEN_ALPHABET) for _ in range(length))


def _expand_ip_variants(raw_addr: str) -> set[str]:
    val = (raw_addr or "").strip().lower()
    if not val:
        return set()
    if val.startswith("[") and val.endswith("]"):
        val = val[1:-1].strip()
    variants = {val}
    no_zone = val.split("%", 1)[0]
    if no_zone:
        variants.add(no_zone)
    try:
        ip = ipaddress.ip_address(no_zone)
    except ValueError:
        return variants
    variants.add(str(ip).lower())
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        mapped_v4 = str(ip.ipv4_mapped).lower()
        variants.add(mapped_v4)
        variants.add(f"::ffff:{mapped_v4}")
    return variants


def parse_allowed_hosts(
    raw_values: list[str] | set[str] | tuple[str, ...] | str | None,
) -> frozenset[str]:
    if not raw_values:
        return frozenset()
    items = [raw_values] if isinstance(raw_values, str) else list(raw_values)
    out: set[str] = set()
    for item in items:
        for part in str(item or "").split(","):
            cleaned = part.strip()
            if not cleaned:
                continue
            out.update(_expand_ip_variants(cleaned))
    return frozenset(out)


def _extra_content_type(path: Path) -> str:
    ext = path.suffix.lower()
    mapping = {
        ".html": "text/html; charset=utf-8",
        ".htm": "text/html; charset=utf-8",
        ".json": "application/json; charset=utf-8",
        ".csv": "text/csv; charset=utf-8",
        ".js": "application/javascript; charset=utf-8",
        ".css": "text/css; charset=utf-8",
        ".svg": "image/svg+xml",
        ".png": "image/png",
        ".jpg": "image/jpeg",
        ".jpeg": "image/jpeg",
        ".webp": "image/webp",
        ".gif": "image/gif",
        ".ico": "image/x-icon",
        ".txt": "text/plain; charset=utf-8",
        ".log": "text/plain; charset=utf-8",
    }
    if ext in mapping:
        return mapping[ext]
    guessed, _ = mimetypes.guess_type(str(path))
    return guessed or "application/octet-stream"


def _validate_iso_date(val: str) -> bool:
    if not val:
        return True
    try:
        datetime.strptime(val, "%Y-%m-%d")
        return True
    except ValueError:
        return False


class JobConflictError(RuntimeError):
    def __init__(self, active_job_id: str, active_kind: str):
        super().__init__(f"已有寫入任務正在執行中（{active_kind}: {active_job_id}）")
        self.active_job_id = active_job_id
        self.active_kind = active_kind


class JobManager:
    """Thread-safe background job runner with 500-line ring buffer and 30-job history."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._jobs: dict[str, dict] = {}
        self._order: deque[str] = deque(maxlen=MAX_JOB_HISTORY)
        self._active_write_job_id: str | None = None

    def _serialize(self, job: dict, include_logs: bool = False) -> dict:
        logs = list(job["logs"])
        data = {
            "id": job["id"],
            "kind": job["kind"],
            "title": job["title"],
            "is_write": job["is_write"],
            "status": job["status"],
            "returncode": job["returncode"],
            "started_at": job["started_at"],
            "finished_at": job["finished_at"],
            "duration_ms": (
                int((time.monotonic() - job["t0"]) * 1000)
                if job["status"] == "running"
                else job["duration_ms"]
            ),
            "line_count": len(logs),
            "result": job["result"],
        }
        if include_logs:
            data["logs"] = logs
        return data

    def active_write_job(self) -> dict | None:
        with self._lock:
            if not self._active_write_job_id:
                return None
            job = self._jobs.get(self._active_write_job_id)
            if job and job["status"] == "running":
                return self._serialize(job, include_logs=False)
            self._active_write_job_id = None
            return None

    def active_any_job(self) -> dict | None:
        with self._lock:
            for jid in reversed(self._order):
                job = self._jobs.get(jid)
                if job and job["status"] == "running":
                    return self._serialize(job, include_logs=False)
            return None

    def list_jobs(self) -> list[dict]:
        with self._lock:
            items = []
            for jid in reversed(self._order):
                job = self._jobs.get(jid)
                if job:
                    items.append(self._serialize(job, include_logs=False))
            return items

    def get_job(self, job_id: str) -> dict | None:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return None
            return self._serialize(job, include_logs=True)

    def _create_job(self, kind: str, title: str) -> dict:
        is_write = kind in WRITE_JOB_KINDS
        with self._lock:
            if is_write and self._active_write_job_id:
                cur = self._jobs.get(self._active_write_job_id)
                if cur and cur["status"] == "running":
                    raise JobConflictError(cur["id"], cur["kind"])
                self._active_write_job_id = None

            jid = f"job-{datetime.now(TZ_TPE).strftime('%Y%m%d%H%M%S')}-{secrets.token_hex(3)}"
            if len(self._order) == MAX_JOB_HISTORY:
                oldest = self._order[0]
                if oldest != self._active_write_job_id:
                    self._jobs.pop(oldest, None)

            job = {
                "id": jid,
                "kind": kind,
                "title": title,
                "is_write": is_write,
                "status": "running",
                "returncode": None,
                "started_at": now_tpe_str(),
                "finished_at": "",
                "t0": time.monotonic(),
                "duration_ms": 0,
                "logs": deque(maxlen=MAX_LOG_LINES),
                "result": None,
            }
            self._jobs[jid] = job
            self._order.append(jid)
            if is_write:
                self._active_write_job_id = jid
            return job

    def append_log(self, job_id: str, line: str) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job:
                job["logs"].append(line.rstrip("\r\n"))

    def finish_job(self, job_id: str, status: str, returncode: int, result: dict | None = None) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return
            job["status"] = status
            job["returncode"] = returncode
            job["finished_at"] = now_tpe_str()
            job["duration_ms"] = int((time.monotonic() - job["t0"]) * 1000)
            if result is not None:
                job["result"] = result
            if self._active_write_job_id == job_id:
                self._active_write_job_id = None

    def start_subprocess_job(
        self,
        kind: str,
        title: str,
        cmd: list[str],
        cwd: Path,
        env: dict[str, str],
        parse_report_dir: bool = False,
    ) -> dict:
        job = self._create_job(kind, title)
        jid = job["id"]

        def _runner() -> None:
            report_dir = ""
            try:
                self.append_log(jid, f"$ {' '.join(cmd)}")
                proc = subprocess.Popen(
                    cmd,
                    cwd=str(cwd),
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    errors="replace",
                    bufsize=1,
                )
                assert proc.stdout is not None
                for line in proc.stdout:
                    clean = line.rstrip("\r\n")
                    self.append_log(jid, clean)
                    if parse_report_dir and clean.startswith("REPORT_DIR="):
                        report_dir = clean.split("=", 1)[1].strip()
                rc = proc.wait()
                res = {"report_dir": report_dir, "report_name": Path(report_dir).name} if report_dir else None
                self.finish_job(jid, "succeeded" if rc == 0 else "failed", rc, res)
            except Exception as exc:
                self.append_log(jid, f"[ERROR] 任務執行發生例外：{exc}")
                self.finish_job(jid, "failed", 1, {"error": str(exc)})

        t = threading.Thread(target=_runner, name=f"ucss-{jid}", daemon=True)
        t.start()
        return self.get_job(jid)  # type: ignore[return-value]

    def start_custom_job(self, kind: str, title: str, fn) -> dict:
        job = self._create_job(kind, title)
        jid = job["id"]

        def _runner() -> None:
            try:
                rc, result = fn(lambda line: self.append_log(jid, line))
                self.finish_job(jid, "succeeded" if rc == 0 else "failed", rc, result)
            except Exception as exc:
                self.append_log(jid, f"[ERROR] 任務執行發生例外：{exc}")
                self.finish_job(jid, "failed", 1, {"error": str(exc)})

        t = threading.Thread(target=_runner, name=f"ucss-{jid}", daemon=True)
        t.start()
        return self.get_job(jid)  # type: ignore[return-value]


class ConsoleContext:
    def __init__(
        self,
        root_dir: Path,
        bind: str,
        port: int,
        token: str | None,
        allowed_hosts: list[str] | set[str] | tuple[str, ...] | str | None = None,
        session_ttl_seconds: float = DEFAULT_SESSION_TTL_SECONDS,
    ) -> None:
        self.root_dir = root_dir.resolve()
        self.pack_dir = SCRIPT_DIR
        self.bind = bind
        self.port = port
        self.loopback = is_loopback_host(bind)
        self.allowed_hosts = parse_allowed_hosts(allowed_hosts)
        self.sessions = SessionStore(ttl_seconds=session_ttl_seconds)

        clean_token = token.strip() if isinstance(token, str) else ""
        if clean_token:
            self.auth_required = True
            self.token = clean_token
            self.auto_generated_token = False
        elif not self.loopback:
            self.auth_required = True
            self.token = generate_access_token(bind)
            self.auto_generated_token = True
        else:
            self.auth_required = False
            self.token = ""
            self.auto_generated_token = False

        self.jobs = JobManager()
        self.exc_lock = threading.Lock()
        self.inv_lock = threading.Lock()
        self.reports_lock = threading.Lock()
        self.auth_limiter = AuthRateLimiter()

        # Ensure standard subdirectories exist under root_dir
        for sub in ("collected", "images", "reports", "exceptions", "work", "cache", "inventory"):
            (self.root_dir / sub).mkdir(parents=True, exist_ok=True)
        if not self.exceptions_file.exists():
            self._atomic_write_json(self.exceptions_file, {"exceptions": []})

    @property
    def scanpack_sh(self) -> Path:
        candidate = self.root_dir / "scanpack.sh"
        if candidate.is_file():
            return candidate
        return self.pack_dir / "scanpack.sh"

    @property
    def index_html(self) -> Path:
        candidate = self.root_dir / "web" / "index.html"
        if candidate.is_file():
            return candidate
        return self.pack_dir / "web" / "index.html"

    @property
    def guide_html(self) -> Path:
        candidate = self.root_dir / "web" / "guide.html"
        if candidate.is_file():
            return candidate
        return self.pack_dir / "web" / "guide.html"

    @property
    def assets_dir(self) -> Path:
        candidate = (self.root_dir / "web" / "assets").resolve()
        if candidate.is_dir():
            return candidate
        return (self.pack_dir / "web" / "assets").resolve()

    @property
    def reports_dir(self) -> Path:
        return (self.root_dir / "reports").resolve()

    @property
    def collected_dir(self) -> Path:
        return (self.root_dir / "collected").resolve()

    @property
    def images_dir(self) -> Path:
        return (self.root_dir / "images").resolve()

    @property
    def exceptions_file(self) -> Path:
        return (self.root_dir / "exceptions" / "ignore.json").resolve()

    @property
    def inventory_file(self) -> Path:
        return (self.root_dir / "inventory" / "hosts.json").resolve()

    def build_subprocess_env(self, offline: bool = False) -> dict[str, str]:
        env = os.environ.copy()
        env["PACK_DIR"] = str(self.pack_dir)
        env["SCANPACK_CACHE_DIR"] = str((self.root_dir / "cache").resolve())
        env["SCANPACK_REPORT_ROOT"] = str(self.reports_dir)
        env["SCANPACK_EXC_DIR"] = str((self.root_dir / "exceptions").resolve())
        env["SCANPACK_WORK_DIR"] = str((self.root_dir / "work").resolve())
        env["SCANPACK_COLLECTED_DIR"] = str(self.collected_dir)
        env["SCANPACK_IMAGES_DIR"] = str(self.images_dir)
        env["SCANPACK_INVENTORY_DIR"] = str((self.root_dir / "inventory").resolve())
        env["SCANPACK_INVENTORY_FILE"] = str(self.inventory_file)
        if (self.root_dir / "bin").is_dir():
            env["SCANPACK_BIN_DIR"] = str((self.root_dir / "bin").resolve())
        else:
            env["SCANPACK_BIN_DIR"] = str((self.pack_dir / "bin").resolve())
        if offline:
            env["UCSS_OFFLINE"] = "1"
        return env

    def verify_token(self, candidate: str) -> bool:
        if not self.auth_required:
            return True
        norm_cand = (candidate or "").strip().lower()
        norm_tok = self.token.strip().lower()
        if not norm_cand or not norm_tok:
            return False
        return hmac.compare_digest(norm_cand.encode("utf-8"), norm_tok.encode("utf-8"))

    @staticmethod
    def _atomic_write_json(target: Path, payload: dict) -> None:
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                dir=str(target.parent),
                prefix=f".{target.name}.",
                suffix=".tmp",
                delete=False,
                encoding="utf-8",
            ) as f:
                tmp_path = Path(f.name)
                json.dump(payload, f, ensure_ascii=False, indent=2)
                f.write("\n")
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp_path, 0o644)
            os.replace(tmp_path, target)
        except Exception:
            if tmp_path and tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass
            raise

    @staticmethod
    def _normalize_exception_record(raw_item: dict) -> dict:
        item = dict(raw_item)
        if item.get("approver") is None:
            item["approver"] = ""
        if item.get("ticket") is None:
            item["ticket"] = ""
        if not item.get("status"):
            item["status"] = "risk_accepted"
        return item

    def load_exceptions_data(self) -> list[dict]:
        with self.exc_lock:
            if not self.exceptions_file.exists():
                return []
            try:
                raw = self.exceptions_file.read_text(encoding="utf-8").strip()
                if not raw:
                    return []
                data = json.loads(raw)
                items = None
                if isinstance(data, list):
                    items = data
                elif isinstance(data, dict) and isinstance(data.get("exceptions"), list):
                    items = data["exceptions"]
                if items is not None:
                    return [self._normalize_exception_record(x) for x in items if isinstance(x, dict)]
            except Exception:
                return []
        return []

    def add_exception(self, entry: dict) -> tuple[dict, list[dict]]:
        if not isinstance(entry, dict):
            raise ValueError("例外資料必須為 JSON 物件。")
        eid = str(entry.get("id") or entry.get("cve") or "").strip()
        if not eid:
            raise ValueError("CVE／編號（id）不可為空。")
        if any(ord(c) < 32 or ord(c) == 127 for c in eid):
            raise ValueError("CVE／編號不可包含控制字元。")

        target = str(entry.get("target") or "*").strip() or "*"
        pkg = str(entry.get("package") or "*").strip() or "*"
        reason = str(entry.get("reason") or "").strip()
        expires = str(entry.get("expires") or "").strip()
        if not _validate_iso_date(expires):
            raise ValueError("到期日格式必須為 YYYY-MM-DD（或留空）。")

        raw_approver = entry.get("approver")
        if raw_approver is None:
            approver = ""
        elif not isinstance(raw_approver, str):
            raise ValueError("approver 必須為字串。")
        else:
            approver = raw_approver.strip()
        if any(ord(c) < 32 or ord(c) == 127 for c in approver):
            raise ValueError("approver 不可包含控制字元。")
        if len(approver) > 80:
            raise ValueError("approver 長度不可超過 80 字元。")

        raw_ticket = entry.get("ticket")
        if raw_ticket is None:
            ticket = ""
        elif not isinstance(raw_ticket, str):
            raise ValueError("ticket 必須為字串。")
        else:
            ticket = raw_ticket.strip()
        if any(ord(c) < 32 or ord(c) == 127 for c in ticket):
            raise ValueError("ticket 不可包含控制字元。")
        if len(ticket) > 80:
            raise ValueError("ticket 長度不可超過 80 字元。")

        raw_status = entry.get("status")
        if raw_status is None or (isinstance(raw_status, str) and not raw_status.strip()):
            status = "risk_accepted"
        elif not isinstance(raw_status, str):
            raise ValueError(f"status 僅允許：{', '.join(VALID_EXCEPTION_STATUSES)}。")
        else:
            status = raw_status.strip().lower()
        if status not in VALID_EXCEPTION_STATUSES:
            raise ValueError(f"status 僅允許：{', '.join(VALID_EXCEPTION_STATUSES)}。")

        item = {
            "id": eid,
            "target": target,
            "package": pkg,
            "reason": reason,
            "expires": expires,
            "approver": approver,
            "ticket": ticket,
            "status": status,
        }
        with self.exc_lock:
            cur = self._load_exceptions_unlocked()
            cur.append(item)
            self._atomic_write_json(self.exceptions_file, {"exceptions": cur})
            return item, [self._normalize_exception_record(x) for x in cur if isinstance(x, dict)]

    def _load_exceptions_unlocked(self) -> list[dict]:
        if not self.exceptions_file.exists():
            return []
        raw = self.exceptions_file.read_text(encoding="utf-8").strip()
        if not raw:
            return []
        data = json.loads(raw)
        if isinstance(data, list):
            return list(data)
        if isinstance(data, dict) and isinstance(data.get("exceptions"), list):
            return list(data["exceptions"])
        return []

    def delete_exception(self, idx: int) -> tuple[dict, list[dict]]:
        with self.exc_lock:
            cur = self._load_exceptions_unlocked()
            if idx < 0 or idx >= len(cur):
                raise IndexError(f"找不到索引為 {idx} 的例外紀錄。")
            removed = cur.pop(idx)
            self._atomic_write_json(self.exceptions_file, {"exceptions": cur})
            return removed, [self._normalize_exception_record(x) for x in cur if isinstance(x, dict)]

    def resolve_safe_subpath(self, base: Path, raw_rel: str, allow_base: bool = False) -> Path:
        cleaned = (raw_rel or "").strip().lstrip("/")
        if not cleaned or cleaned == ".":
            if allow_base:
                return base.resolve()
            raise ValueError("目標路徑不可為空。")
        if "\x00" in cleaned:
            raise ValueError("無效的路徑字元。")
        rel_parts = Path(cleaned).parts
        if any(p in ("..", ".") for p in rel_parts):
            raise ValueError("路徑不可包含 '..' 或 '.'。")
        candidate = (base / cleaned).resolve()
        base_resolved = base.resolve()
        if candidate == base_resolved:
            if allow_base:
                return candidate
            raise ValueError("不可直接指定根目錄。")
        try:
            candidate.relative_to(base_resolved)
        except ValueError as exc:
            raise ValueError("路徑超出允許範圍。") from exc
        return candidate

    def browse_targets(self) -> dict:
        collected_items = []
        if self.collected_dir.is_dir():
            for entry in self.collected_dir.iterdir():
                if entry.name.startswith(".") or not entry.is_dir():
                    continue
                try:
                    st = entry.stat()
                    mtime = st.st_mtime
                except OSError:
                    continue
                host_names = []
                try:
                    for sub in sorted(entry.iterdir(), key=lambda p: p.name):
                        if not sub.name.startswith(".") and sub.is_dir():
                            host_names.append(sub.name)
                except OSError:
                    pass
                collected_items.append({
                    "name": entry.name,
                    "mtime": datetime.fromtimestamp(mtime, TZ_TPE).strftime("%Y-%m-%d %H:%M:%S CST (+0800)"),
                    "mtime_epoch": int(mtime),
                    "host_count": len(host_names),
                    "hosts": host_names[:10],
                    "host_names": host_names,
                })
        collected_items.sort(key=lambda x: (x["mtime_epoch"], x["name"]), reverse=True)

        image_items = []
        if self.images_dir.is_dir():
            for entry in self.images_dir.iterdir():
                if entry.name.startswith(".") or not entry.is_file() or not entry.name.endswith(".tar"):
                    continue
                try:
                    st = entry.stat()
                    mtime = st.st_mtime
                    sz = st.st_size
                except OSError:
                    continue
                image_items.append({
                    "name": entry.name,
                    "size_bytes": sz,
                    "mtime": datetime.fromtimestamp(mtime, TZ_TPE).strftime("%Y-%m-%d %H:%M:%S CST (+0800)"),
                    "mtime_epoch": int(mtime),
                })
        image_items.sort(key=lambda x: (x["mtime_epoch"], x["name"]), reverse=True)

        return {"collected": collected_items, "images": image_items}

    def list_reports(self) -> list[dict]:
        with self.reports_lock:
            entries: list[dict] = []
            idx_file = self.reports_dir / "index.json"
            if idx_file.is_file():
                try:
                    loaded = json.loads(idx_file.read_text(encoding="utf-8"))
                    if isinstance(loaded, list):
                        entries = loaded
                except Exception:
                    entries = []

            if not entries:
                for spath in glob.glob(str(self.reports_dir / "*" / "summary.json")):
                    p = Path(spath)
                    dname = p.parent.name
                    doc = report_gen.load_json_safe(str(p))
                    if not isinstance(doc, dict):
                        continue
                    kpis = doc.get("kpis") or {}
                    kev_total_val = kpis["kev_total"] if ("kev_total" in kpis and kpis["kev_total"] is not None) else None
                    entry = {
                        "dir": dname,
                        "generated_at": doc.get("generated_at") or "",
                        "scan_mode": report_gen.normalize_scan_mode(doc.get("scan_mode")) or "online",
                        "schema_version": doc.get("schema_version") or 1,
                        "db_metadata": report_gen.compact_db_metadata(doc.get("db_metadata") or {}),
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

            # Enrich & normalize with summary KPIs while keeping newest-first order
            idx_dirty = False
            enriched = []
            for item in entries:
                if not isinstance(item, dict) or not item.get("dir"):
                    continue
                dname = str(item["dir"])
                sum_path = self.reports_dir / dname / "summary.json"
                rep_html = self.reports_dir / dname / "report.html"
                if not sum_path.is_file() and not rep_html.is_file():
                    continue
                copy_item = dict(item)
                needs_enrich = (
                    "fixable_total" not in copy_item
                    or "kev_total" not in copy_item
                    or "fix_pro" not in copy_item
                    or "fix_available" not in copy_item
                    or "fix_none" not in copy_item
                    or "fix_unknown" not in copy_item
                    or "schema_version" not in copy_item
                    or "scan_mode" not in copy_item
                )
                needs_kev_sync = (
                    copy_item.get("kev_total") in (0, None)
                    or "kev_unchecked_targets" not in copy_item
                    or "total_targets" not in copy_item
                )
                if (needs_enrich or needs_kev_sync) and sum_path.is_file():
                    doc = report_gen.load_json_safe(str(sum_path))
                    if isinstance(doc, dict):
                        kpis = doc.get("kpis") or {}
                        expected_kev = kpis["kev_total"] if ("kev_total" in kpis and kpis["kev_total"] is not None) else None
                        if copy_item.get("kev_total") != expected_kev:
                            copy_item["kev_total"] = expected_kev
                            if idx_file.is_file() and item.get("kev_total") == 0 and expected_kev is None:
                                item["kev_total"] = None
                                idx_dirty = True
                        if "kev_unchecked_targets" in kpis and kpis["kev_unchecked_targets"] is not None:
                            copy_item["kev_unchecked_targets"] = kpis["kev_unchecked_targets"]
                        if "total_targets" in kpis and kpis["total_targets"] is not None:
                            copy_item["total_targets"] = kpis["total_targets"]
                        elif "target_count" in kpis and kpis["target_count"] is not None:
                            copy_item["total_targets"] = kpis["target_count"]
                        if needs_enrich:
                            copy_item["fixable_total"] = kpis.get("fixable_total", 0)
                            copy_item["fix_pro"] = kpis.get("fix_pro", 0)
                            if "fix_available" in kpis:
                                copy_item["fix_available"] = kpis.get("fix_available", 0)
                            if "fix_none" in kpis:
                                copy_item["fix_none"] = kpis.get("fix_none", 0)
                            if "fix_unknown" in kpis:
                                copy_item["fix_unknown"] = kpis.get("fix_unknown", 0)
                            copy_item["high_fixable"] = kpis.get("high_fixable", copy_item.get("high_fixable", 0))
                            copy_item["active_count"] = kpis.get("active_findings", copy_item.get("active_count", 0))
                            copy_item["target_count"] = kpis.get("target_count", len(copy_item.get("hosts") or []))
                            copy_item["schema_version"] = doc.get("schema_version") or 1
                            copy_item["scan_mode"] = report_gen.normalize_scan_mode(doc.get("scan_mode")) or "online"
                copy_item["scan_mode"] = report_gen.normalize_scan_mode(copy_item.get("scan_mode")) or "online"
                copy_item.setdefault("report_url", f"{dname}/report.html")
                copy_item["has_report_html"] = rep_html.is_file()
                enriched.append(copy_item)

            if idx_dirty and idx_file.is_file():
                try:
                    report_gen._atomic_write(
                        str(idx_file),
                        lambda f: json.dump(entries, f, ensure_ascii=False, indent=2),
                    )
                except OSError:
                    pass

            enriched.sort(key=lambda e: (str(e.get("generated_at") or ""), str(e.get("dir") or "")), reverse=True)
            return enriched


class ConsoleHandler(BaseHTTPRequestHandler):
    server_version = f"ucss-pack-console/{CONSOLE_VERSION}"

    def setup(self) -> None:
        try:
            self.request.settimeout(REQUEST_TIMEOUT_SECONDS)
        except OSError:
            pass
        super().setup()

    @property
    def ctx(self) -> ConsoleContext:
        return self.server.ctx  # type: ignore[attr-defined]

    def log_message(self, format: str, *args) -> None:
        # Quiet default stderr request spam; critical startup info goes to stdout.
        return

    def _client_ip(self) -> str:
        if self.client_address and len(self.client_address) >= 1:
            return str(self.client_address[0])
        return "unknown"

    @staticmethod
    def _parse_host_header(raw_host: str) -> tuple[str | None, int | None]:
        val = (raw_host or "").strip()
        if not val or any(c in val for c in ("/", "@", "?", "#", "\\")) or any(c.isspace() for c in val):
            return None, None
        if val.endswith(":"):
            return None, None
        try:
            parsed = urlparse(f"http://{val}")
        except ValueError:
            return None, None
        if (
            not parsed.hostname
            or parsed.path
            or parsed.params
            or parsed.query
            or parsed.fragment
            or parsed.username is not None
            or parsed.password is not None
        ):
            return None, None
        try:
            port = parsed.port
        except ValueError:
            return None, None
        if port is not None and (port < 1 or port > 65535):
            return None, None
        return parsed.hostname.lower(), port

    def _allowed_host_names_for_request(self) -> set[str]:
        allowed: set[str] = {"localhost", "127.0.0.1", "::1"}
        allowed.update(self.ctx.allowed_hosts)
        try:
            sockname = self.connection.getsockname()
            if sockname and len(sockname) >= 1 and sockname[0]:
                allowed.update(_expand_ip_variants(str(sockname[0])))
        except Exception:
            pass
        return allowed

    def _check_host_header(self) -> bool:
        host_headers = self.headers.get_all("Host") or []
        if len(host_headers) != 1:
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "禁止存取：缺少或重複的 Host 標頭。"})
            return False
        host_name, _ = self._parse_host_header(host_headers[0])
        if not host_name:
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "禁止存取：Host 標頭格式無效。"})
            return False
        allowed = self._allowed_host_names_for_request()
        candidates = _expand_ip_variants(host_name)
        if not (candidates & allowed):
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": f"禁止存取：未授權的 Host（{host_name}）。"})
            return False
        return True

    @staticmethod
    def _parse_origin_url(raw_url: str) -> tuple[str | None, int | None, str | None]:
        val = (raw_url or "").strip()
        if not val or val.lower() == "null":
            return None, None, None
        try:
            parsed = urlparse(val)
        except ValueError:
            return None, None, None
        scheme = (parsed.scheme or "").lower()
        if scheme not in ("http", "https") or not parsed.hostname:
            return None, None, None
        try:
            port = parsed.port
        except ValueError:
            return None, None, None
        return parsed.hostname.lower(), port, scheme

    def _check_same_origin(self) -> bool:
        origin = self.headers.get("Origin")
        referer = self.headers.get("Referer")
        if origin is None and referer is None:
            return True

        host_name, host_port = self._parse_host_header(self.headers.get("Host") or "")
        if not host_name:
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "同源驗證失敗：缺少有效的 Host 標頭。"})
            return False

        source_val = origin if origin is not None else referer
        req_host, req_port, req_scheme = self._parse_origin_url(source_val or "")
        if not req_host or not req_scheme:
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "同源驗證失敗：來源標頭無效。"})
            return False

        if is_loopback_bind(req_host) and is_loopback_bind(host_name):
            host_ok = True
        else:
            host_ok = (req_host == host_name)

        if not host_ok:
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "同源驗證失敗（禁止跨站狀態變更請求）。"})
            return False

        req_eff_port = req_port if req_port is not None else (443 if req_scheme == "https" else 80)
        if host_port is not None:
            port_ok = (req_eff_port == host_port)
        else:
            port_ok = (req_port is None) or (req_eff_port in (80, 443))

        if not port_ok:
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "同源驗證失敗（來源埠號不符）。"})
            return False
        return True

    def _send_rate_limited(self, retry_after: int, text_plain: bool = False) -> None:
        msg = f"Token 嘗試失敗次數過多，已暫時鎖定，請於 {retry_after} 秒後再試。"
        if text_plain:
            self._send_bytes(
                HTTPStatus.TOO_MANY_REQUESTS,
                msg.encode("utf-8"),
                "text/plain; charset=utf-8",
                extra_headers={"Retry-After": str(retry_after)},
            )
        else:
            self._send_json(
                HTTPStatus.TOO_MANY_REQUESTS,
                {"ok": False, "error": msg, "retry_after": retry_after},
                extra_headers={"Retry-After": str(retry_after)},
            )

    def _extract_bearer_token(self) -> str:
        auth = self.headers.get("Authorization", "")
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        return ""

    def _extract_session_cookie(self) -> str:
        raw_cookie = self.headers.get("Cookie", "")
        if not raw_cookie:
            return ""
        c = SimpleCookie()
        try:
            c.load(raw_cookie)
            if COOKIE_NAME in c:
                return c[COOKIE_NAME].value.strip()
        except Exception:
            pass
        for part in raw_cookie.split(";"):
            if "=" not in part:
                continue
            k, v = part.split("=", 1)
            if k.strip() == COOKIE_NAME:
                return v.strip().strip('"')
        return ""

    def _is_authenticated(self) -> bool:
        if not self.ctx.auth_required:
            return True
        bearer = self._extract_bearer_token()
        if bearer and self.ctx.verify_token(bearer):
            return True
        sid = self._extract_session_cookie()
        if sid and self.ctx.sessions.validate_session(sid):
            return True
        return False

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        if status != HTTPStatus.NO_CONTENT:
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD" and status != HTTPStatus.NO_CONTENT:
            self.wfile.write(body)

    def _send_file_stream(self, path: Path, content_type: str) -> None:
        try:
            fp = open(path, "rb")
        except OSError as exc:
            self._send_bytes(HTTPStatus.INTERNAL_SERVER_ERROR, str(exc).encode("utf-8"), "text/plain; charset=utf-8")
            return
        with fp:
            try:
                file_size = os.fstat(fp.fileno()).st_size
            except OSError as exc:
                self._send_bytes(HTTPStatus.INTERNAL_SERVER_ERROR, str(exc).encode("utf-8"), "text/plain; charset=utf-8")
                return

            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(file_size))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if self.command == "HEAD":
                return

            try:
                try:
                    self.request.settimeout(DOWNLOAD_WRITE_TIMEOUT_SECONDS)
                except OSError:
                    pass
                while True:
                    chunk = fp.read(STREAM_CHUNK_SIZE)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError):
                self.close_connection = True
            finally:
                try:
                    self.request.settimeout(REQUEST_TIMEOUT_SECONDS)
                except OSError:
                    pass

    def _send_json(
        self,
        status: int,
        payload: dict | list,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_bytes(status, raw, "application/json; charset=utf-8", extra_headers)

    def _read_json_body(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as exc:
            raise ValueError("無效的 Content-Length。") from exc
        if length <= 0:
            return {}
        ctype = (self.headers.get("Content-Type") or "").lower()
        media_type = ctype.split(";", 1)[0].strip()
        if media_type != "application/json":
            raise UnsupportedMediaTypeError("Content-Type 必須為 application/json。")
        if length > 2 * 1024 * 1024:
            raise ValueError("請求內容過大（上限 2 MiB）。")
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise ValueError(f"JSON 格式錯誤：{exc}") from exc
        if not isinstance(data, dict):
            raise ValueError("請求主體必須為 JSON 物件。")
        return data

    def _require_auth_api(self) -> bool:
        if not self.ctx.auth_required:
            return True
        sid = self._extract_session_cookie()
        if sid and self.ctx.sessions.validate_session(sid):
            return True
        ip = self._client_ip()
        retry_after = self.ctx.auth_limiter.check_locked(ip)
        if retry_after > 0:
            self._send_rate_limited(retry_after)
            return False
        bearer = self._extract_bearer_token()
        if bearer and self.ctx.verify_token(bearer):
            self.ctx.auth_limiter.reset(ip)
            return True
        if bearer:
            self.ctx.auth_limiter.record_failure(ip)
        self._send_json(
            HTTPStatus.UNAUTHORIZED,
            {"ok": False, "error": "需要 Token 驗證才能存取此功能。", "auth_required": True},
        )
        return False

    def do_OPTIONS(self) -> None:
        if not self._check_host_header():
            return
        self._send_bytes(
            HTTPStatus.NO_CONTENT,
            b"",
            "text/plain; charset=utf-8",
            extra_headers={"Allow": "GET, HEAD, POST, PUT, DELETE, OPTIONS"},
        )

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_GET(self) -> None:
        if not self._check_host_header():
            return
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/" or path == "/index.html":
            idx = self.ctx.index_html
            if not idx.is_file():
                self._send_bytes(HTTPStatus.NOT_FOUND, b"Missing web/index.html", "text/plain; charset=utf-8")
                return
            self._send_file_stream(idx, "text/html; charset=utf-8")
            return

        if path in ("/guide", "/guide.html"):
            guide = self.ctx.guide_html
            if not guide.is_file():
                msg = (
                    "<!DOCTYPE html><html lang='zh-Hant'><head><meta charset='UTF-8'>"
                    "<title>使用教學尚未建置</title></head>"
                    "<body style='font-family:sans-serif;padding:2rem;color:#333;'>"
                    "<h1>使用教學頁面（web/guide.html）尚未建立</h1>"
                    "<p>此路由已預留，待放置 <code>web/guide.html</code> 後即可顯示。</p>"
                    "</body></html>"
                ).encode("utf-8")
                self._send_bytes(HTTPStatus.NOT_FOUND, msg, "text/html; charset=utf-8")
                return
            self._send_file_stream(guide, "text/html; charset=utf-8")
            return

        if path.startswith("/assets/"):
            self._serve_asset_file(path[len("/assets/"):])
            return

        if path == "/health":
            self._send_json(HTTPStatus.OK, {"ok": True})
            return

        if path == "/api/auth/status":
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "auth_required": self.ctx.auth_required,
                    "authenticated": self._is_authenticated(),
                },
            )
            return

        if path.startswith("/reports/"):
            if self.ctx.auth_required:
                sid = self._extract_session_cookie()
                if not (sid and self.ctx.sessions.validate_session(sid)):
                    ip = self._client_ip()
                    retry_after = self.ctx.auth_limiter.check_locked(ip)
                    if retry_after > 0:
                        self._send_rate_limited(retry_after, text_plain=True)
                        return
                    bearer = self._extract_bearer_token()
                    if not (bearer and self.ctx.verify_token(bearer)):
                        if bearer:
                            self.ctx.auth_limiter.record_failure(ip)
                        self._send_bytes(
                            HTTPStatus.UNAUTHORIZED,
                            "需要 Token 驗證：請先於主控制台登入。".encode("utf-8"),
                            "text/plain; charset=utf-8",
                        )
                        return
                    self.ctx.auth_limiter.reset(ip)
            self._serve_report_file(path[len("/reports/"):])
            return

        if path.startswith("/api/"):
            if not self._require_auth_api():
                return
            self._handle_api_get(path, parse_qs(parsed.query))
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "找不到指定路徑。"})

    def do_POST(self) -> None:
        if not self._check_host_header():
            return
        if not self._check_same_origin():
            return
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/auth/login":
            try:
                body = self._read_json_body()
            except UnsupportedMediaTypeError as exc:
                self._send_json(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"ok": False, "error": str(exc)})
                return
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                return
            if not self.ctx.auth_required:
                self._send_json(HTTPStatus.OK, {"ok": True, "auth_required": False, "authenticated": True})
                return
            ip = self._client_ip()
            retry_after = self.ctx.auth_limiter.check_locked(ip)
            if retry_after > 0:
                self._send_rate_limited(retry_after)
                return
            tok = str(body.get("token") or "").strip()
            if not self.ctx.verify_token(tok):
                self.ctx.auth_limiter.record_failure(ip)
                self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Token 驗證失敗，請確認輸入是否正確。"})
                return
            self.ctx.auth_limiter.reset(ip)
            session_id = self.ctx.sessions.create_session()
            cookie_val = f"{COOKIE_NAME}={session_id}; Path=/; HttpOnly; SameSite=Strict"
            self._send_json(
                HTTPStatus.OK,
                {"ok": True, "auth_required": True, "authenticated": True},
                extra_headers={"Set-Cookie": cookie_val},
            )
            return

        if path in ("/api/auth/logout", "/api/logout"):
            sid = self._extract_session_cookie()
            if sid:
                self.ctx.sessions.delete_session(sid)
            cookie_val = f"{COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict"
            self._send_json(
                HTTPStatus.OK,
                {"ok": True, "authenticated": not self.ctx.auth_required},
                extra_headers={"Set-Cookie": cookie_val},
            )
            return

        if not path.startswith("/api/"):
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "找不到指定 API 路徑。"})
            return

        if not self._require_auth_api():
            return

        try:
            body = self._read_json_body()
        except UnsupportedMediaTypeError as exc:
            self._send_json(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"ok": False, "error": str(exc)})
            return
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
            return

        self._handle_api_post(path, body)

    def do_PUT(self) -> None:
        if not self._check_host_header():
            return
        if not self._check_same_origin():
            return
        parsed = urlparse(self.path)
        path = parsed.path
        if not path.startswith("/api/hosts/"):
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "找不到指定 API 路徑。"})
            return
        if not self._require_auth_api():
            return
        try:
            body = self._read_json_body()
        except UnsupportedMediaTypeError as exc:
            self._send_json(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"ok": False, "error": str(exc)})
            return
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
            return

        alias = unquote(path[len("/api/hosts/"):]).strip()
        if not alias:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "缺少主機別名或 ID。"})
            return
        try:
            with self.ctx.inv_lock:
                updated = collector.update_host(alias, body, path=str(self.ctx.inventory_file))
            self._send_json(HTTPStatus.OK, {"ok": True, "host": updated})
        except collector.ValidationError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})

    def do_DELETE(self) -> None:
        if not self._check_host_header():
            return
        if not self._check_same_origin():
            return
        parsed = urlparse(self.path)
        path = parsed.path
        if not path.startswith("/api/"):
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "找不到指定 API 路徑。"})
            return
        if not self._require_auth_api():
            return

        if path.startswith("/api/hosts/"):
            alias = unquote(path[len("/api/hosts/"):]).strip()
            if not alias:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "缺少主機別名或 ID。"})
                return
            try:
                with self.ctx.inv_lock:
                    removed = collector.delete_host(alias, path=str(self.ctx.inventory_file))
                self._send_json(HTTPStatus.OK, {"ok": True, "deleted": removed})
            except collector.ValidationError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
            return

        if path.startswith("/api/exceptions/"):
            idx_str = unquote(path[len("/api/exceptions/"):]).strip()
            try:
                idx = int(idx_str)
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "例外索引必須為整數。"})
                return
            try:
                removed, items = self.ctx.delete_exception(idx)
                self._send_json(HTTPStatus.OK, {"ok": True, "deleted": removed, "exceptions": items})
            except IndexError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": str(exc)})
            return

        if path.startswith("/api/reports/"):
            raw_ts = unquote(path[len("/api/reports/"):])
            if (
                not raw_ts
                or "/" in raw_ts
                or "\\" in raw_ts
                or "\x00" in raw_ts
                or raw_ts in (".", "..")
                or ".." in raw_ts
                or not SAFE_REPORT_NAME_RE.match(raw_ts)
            ):
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "無效的報告目錄名稱。"})
                return
            reports_base = self.ctx.reports_dir.resolve()
            candidate = reports_base / raw_ts
            with self.ctx.reports_lock:
                if candidate.is_symlink():
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "拒絕刪除符號連結報告目錄。"})
                    return
                target_dir = candidate.resolve()
                if target_dir.parent != reports_base:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "報告路徑超出允許範圍。"})
                    return
                if not target_dir.exists() or not target_dir.is_dir():
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"找不到報告目錄：{raw_ts}"})
                    return
                active = self.ctx.jobs.active_write_job()
                if active:
                    self._send_json(
                        HTTPStatus.CONFLICT,
                        {
                            "ok": False,
                            "error": f"已有寫入任務正在執行中（{active['kind']}: {active['id']}）",
                            "job_id": active["id"],
                            "active_job_id": active["id"],
                        },
                    )
                    return
                try:
                    shutil.rmtree(target_dir)
                    report_gen.update_reports_index(str(self.ctx.reports_dir))
                except OSError as exc:
                    self._send_json(
                        HTTPStatus.INTERNAL_SERVER_ERROR,
                        {"ok": False, "error": f"刪除報告目錄失敗：{exc}"},
                    )
                    return
            self._send_json(HTTPStatus.OK, {"ok": True, "deleted": raw_ts})
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "找不到指定 API 路徑。"})

    def _serve_asset_file(self, raw_rel: str) -> None:
        rel = unquote(raw_rel)
        assets_dir = self.ctx.assets_dir
        if not assets_dir.is_dir():
            self._send_bytes(HTTPStatus.NOT_FOUND, b"Assets directory not found", "text/plain; charset=utf-8")
            return
        try:
            target = self.ctx.resolve_safe_subpath(assets_dir, rel, allow_base=False)
        except ValueError as exc:
            self._send_bytes(HTTPStatus.FORBIDDEN, str(exc).encode("utf-8"), "text/plain; charset=utf-8")
            return
        if not target.is_file():
            self._send_bytes(HTTPStatus.NOT_FOUND, b"Not Found", "text/plain; charset=utf-8")
            return
        ctype = _extra_content_type(target)
        self._send_file_stream(target, ctype)

    def _serve_report_file(self, raw_rel: str) -> None:
        rel = unquote(raw_rel)
        if not rel or rel.endswith("/"):
            candidate_rel = (rel + "index.html") if rel else "index.html"
        else:
            candidate_rel = rel
        try:
            target = self.ctx.resolve_safe_subpath(self.ctx.reports_dir, candidate_rel, allow_base=False)
        except ValueError as exc:
            self._send_bytes(HTTPStatus.FORBIDDEN, str(exc).encode("utf-8"), "text/plain; charset=utf-8")
            return

        if target.is_dir():
            if (target / "report.html").is_file():
                target = target / "report.html"
            elif (target / "index.html").is_file():
                target = target / "index.html"
            else:
                self._send_bytes(HTTPStatus.NOT_FOUND, b"Directory listing disabled", "text/plain; charset=utf-8")
                return

        if not target.is_file():
            self._send_bytes(HTTPStatus.NOT_FOUND, b"Not Found", "text/plain; charset=utf-8")
            return

        ctype = _extra_content_type(target)
        self._send_file_stream(target, ctype)

    def _handle_api_get(self, path: str, query: dict[str, list[str]]) -> None:
        if path == "/api/status":
            self._api_status()
            return
        if path == "/api/hosts":
            try:
                with self.ctx.inv_lock:
                    hosts = collector.list_hosts(path=str(self.ctx.inventory_file))
                self._send_json(HTTPStatus.OK, {"ok": True, "hosts": hosts})
            except collector.ValidationError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
            return
        if path == "/api/browse":
            self._send_json(HTTPStatus.OK, {"ok": True, **self.ctx.browse_targets()})
            return
        if path == "/api/reports":
            self._send_json(HTTPStatus.OK, {"ok": True, "reports": self.ctx.list_reports()})
            return
        if path == "/api/exceptions":
            self._send_json(HTTPStatus.OK, {"ok": True, "exceptions": self.ctx.load_exceptions_data()})
            return
        if path == "/api/jobs":
            self._send_json(HTTPStatus.OK, {"ok": True, "jobs": self.ctx.jobs.list_jobs()})
            return
        if path.startswith("/api/jobs/"):
            jid = unquote(path[len("/api/jobs/"):]).strip()
            job = self.ctx.jobs.get_job(jid)
            if not job:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"找不到任務：{jid}"})
                return
            self._send_json(HTTPStatus.OK, {"ok": True, "job": job})
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "找不到指定 API 路徑。"})

    def _api_status(self) -> None:
        env = self.ctx.build_subprocess_env()
        try:
            proc = subprocess.run(
                [str(self.ctx.scanpack_sh), "auto", "status"],
                cwd=str(self.ctx.root_dir),
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
        except Exception as exc:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": f"取得系統狀態失敗：{exc}"})
            return

        if proc.returncode != 0:
            self._send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"ok": False, "error": proc.stderr.strip() or proc.stdout.strip() or "scanpack.sh auto status 執行失敗"},
            )
            return

        try:
            status_data = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": f"狀態 JSON 解析失敗：{exc}"})
            return

        status_data["ok"] = True
        status_data["offline"] = os.environ.get("UCSS_OFFLINE", "0").strip().lower() in ("1", "true", "yes", "offline")
        status_data["server"] = {
            "bind": self.ctx.bind,
            "port": self.ctx.port,
            "auth_required": self.ctx.auth_required,
        }
        status_data["active_job"] = self.ctx.jobs.active_any_job()
        self._send_json(HTTPStatus.OK, status_data)

    def _handle_api_post(self, path: str, body: dict) -> None:
        if path == "/api/self-update/check":
            env = self.ctx.build_subprocess_env()
            try:
                proc = subprocess.run(
                    [str(self.ctx.scanpack_sh), "auto", "self-update", "--check"],
                    cwd=str(self.ctx.root_dir),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
            except subprocess.TimeoutExpired:
                self._send_json(HTTPStatus.GATEWAY_TIMEOUT, {"ok": False, "has_update": False, "output": "檢查遠端版本逾時。"})
                return
            except Exception as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "has_update": False, "output": str(exc)})
                return
            output = (proc.stdout or "") + (("\n" + proc.stderr) if proc.stderr else "")
            has_update = proc.returncode == 0 and ("發現新版本" in output)
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": proc.returncode == 0,
                    "has_update": has_update,
                    "output": output.strip(),
                    "returncode": proc.returncode,
                },
            )
            return

        if path == "/api/self-update/run":
            self._start_write_subprocess_job(
                kind="self-update",
                title="檢查並執行 ucss-pack 自我更新",
                cmd=[str(self.ctx.scanpack_sh), "auto", "self-update"],
            )
            return

        if path == "/api/tools/update":
            try:
                engines = self._parse_engines(body.get("engines"), allow_osv_db=True)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                return
            if not engines:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "請至少勾選一套掃描引擎（trivy / grype / osv / osv-db）。"})
                return
            csv = ",".join(engines)
            self._start_write_subprocess_job(
                kind="tools-update",
                title=f"安裝／更新掃描工具與資料庫（{csv}）",
                cmd=[str(self.ctx.scanpack_sh), "auto", "update", csv],
            )
            return

        if path == "/api/hosts":
            try:
                with self.ctx.inv_lock:
                    created = collector.add_host(body, path=str(self.ctx.inventory_file))
                self._send_json(HTTPStatus.CREATED, {"ok": True, "host": created})
            except collector.ValidationError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
            return

        if path == "/api/hosts/test-adhoc":
            try:
                res = collector.test_host_adhoc(body)
            except collector.ValidationError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, {"ok": True, "result": res})
            return

        if path == "/api/hosts/test":
            raw_aliases = body.get("aliases")
            aliases: list[str] | None = None
            if raw_aliases is not None:
                if not isinstance(raw_aliases, list):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "aliases 必須為字串陣列。"})
                    return
                aliases = [str(a).strip() for a in raw_aliases if str(a).strip()]
            inv_path = str(self.ctx.inventory_file)

            def _run_test(log):
                label = ", ".join(aliases) if aliases else "全部啟用主機"
                log(f"開始測試 SSH 連線：{label}")
                res = collector.test_hosts(aliases=aliases or None, path=inv_path)
                for r in res.get("results") or []:
                    if r.get("ok"):
                        log(f"[PASS] {r['alias']}: {r['os_detected']} | kernel={r['kernel']} | {r['duration_ms']}ms")
                    else:
                        log(f"[FAIL] {r['alias']}: {r['error']}")
                log(f"SSH 測試完成：成功 {res.get('success_count', 0)} 台、失敗 {res.get('failed_count', 0)} 台")
                rc = 0 if res.get("failed_count", 0) == 0 and len(res.get("results") or []) > 0 else 1
                return rc, res

            job = self.ctx.jobs.start_custom_job("hosts-test", "測試主機 SSH 連線", _run_test)
            self._send_json(HTTPStatus.ACCEPTED, {"ok": True, "job": job})
            return

        if path == "/api/hosts/collect":
            raw_aliases = body.get("aliases")
            aliases: list[str] = []
            if raw_aliases is not None:
                if not isinstance(raw_aliases, list):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "aliases 必須為字串陣列。"})
                    return
                aliases = [str(a).strip() for a in raw_aliases if str(a).strip()]
                for a in aliases:
                    try:
                        collector.validate_alias(a)
                    except collector.ValidationError as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                        return
            auto_scan = bool(body.get("auto_scan", False))
            try:
                engines = self._parse_engines(body.get("engines"))
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                return
            if auto_scan and not engines:
                engines = ["trivy", "grype", "osv"]

            offline = bool(body.get("offline", False))
            env = self.ctx.build_subprocess_env(offline=offline)
            scanpack_sh = str(self.ctx.scanpack_sh)
            root_dir = str(self.ctx.root_dir)

            def _run_collect(log):
                cmd = [scanpack_sh, "auto", "collect", "--json"]
                if aliases:
                    cmd.extend(["--hosts", ",".join(aliases)])
                log(f"$ {' '.join(cmd)}")
                proc = subprocess.run(cmd, cwd=root_dir, env=env, capture_output=True, text=True, errors="replace")
                if proc.stderr.strip():
                    for ln in proc.stderr.strip().splitlines():
                        log(ln)
                parsed = None
                try:
                    parsed = json.loads(proc.stdout)
                except Exception:
                    for ln in (proc.stdout or "").splitlines():
                        log(ln)
                if not isinstance(parsed, dict):
                    log("採集輸出無法解析為 JSON。")
                    return 1, {"collect": None}

                out_dir = str(parsed.get("out_dir") or "")
                ok_cnt = int(parsed.get("success_count") or 0)
                fail_cnt = int(parsed.get("failed_count") or 0)
                log(f"採集目錄：{out_dir}")
                for r in parsed.get("results") or []:
                    if r.get("ok"):
                        log(f"[成功] {r.get('alias')}: os={r.get('os_detected')} files={r.get('files_count')} ({r.get('duration_ms')}ms)")
                    else:
                        log(f"[失敗] {r.get('alias')}: {r.get('error')}")
                log(f"採集結果：成功 {ok_cnt} 台、失敗 {fail_cnt} 台")

                result_obj = {"collect": parsed, "report_dir": "", "report_name": ""}
                if ok_cnt <= 0 or not out_dir:
                    return 1, result_obj

                if not auto_scan:
                    return (0 if fail_cnt == 0 else 1), result_obj

                eng_csv = ",".join(engines)
                scan_cmd = [scanpack_sh, "auto", "scan", "collected", out_dir, eng_csv]
                if offline:
                    scan_cmd.append("--offline")
                log(f"--- 接續執行弱點掃描（{eng_csv}）---")
                log(f"$ {' '.join(scan_cmd)}")
                sproc = subprocess.Popen(
                    scan_cmd,
                    cwd=root_dir,
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    errors="replace",
                    bufsize=1,
                )
                assert sproc.stdout is not None
                for ln in sproc.stdout:
                    clean = ln.rstrip("\r\n")
                    log(clean)
                    if clean.startswith("REPORT_DIR="):
                        rdir = clean.split("=", 1)[1].strip()
                        result_obj["report_dir"] = rdir
                        result_obj["report_name"] = Path(rdir).name
                src = sproc.wait()
                return src, result_obj

            try:
                job = self.ctx.jobs.start_custom_job(
                    "collect",
                    "執行 SSH 唯讀採集" + ("並接續掃描" if auto_scan else ""),
                    _run_collect,
                )
                self._send_json(HTTPStatus.ACCEPTED, {"ok": True, "job": job})
            except JobConflictError as exc:
                self._send_json(
                    HTTPStatus.CONFLICT,
                    {"ok": False, "error": str(exc), "job_id": exc.active_job_id, "active_job_id": exc.active_job_id},
                )
            return

        if path == "/api/scan":
            self._api_scan(body)
            return

        if path == "/api/exceptions":
            try:
                item, items = self.ctx.add_exception(body)
                self._send_json(HTTPStatus.CREATED, {"ok": True, "exception": item, "exceptions": items})
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
            return

        if path == "/api/clean":
            target = str(body.get("target") or "").strip()
            if target not in VALID_CLEAN_TARGETS:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"ok": False, "error": "無效的清理目標，僅允許 work、reports、reports_keep、incomplete 或 cache。"},
                )
                return
            if target == "incomplete":
                with self.ctx.reports_lock:
                    active = self.ctx.jobs.active_write_job()
                    if active:
                        self._send_json(
                            HTTPStatus.CONFLICT,
                            {
                                "ok": False,
                                "error": f"已有寫入任務正在執行中（{active['kind']}: {active['id']}）",
                                "job_id": active["id"],
                                "active_job_id": active["id"],
                            },
                        )
                        return
                    try:
                        res = report_gen.clean_incomplete_reports(str(self.ctx.reports_dir))
                    except OSError as exc:
                        self._send_json(
                            HTTPStatus.INTERNAL_SERVER_ERROR,
                            {"ok": False, "error": f"清理中斷掃描殘留失敗：{exc}"},
                        )
                        return
                self._send_json(HTTPStatus.OK, {"ok": True, **res})
                return
            if target == "reports_keep":
                raw_keep = body.get("keep", 5)
                if raw_keep in (None, ""):
                    keep = 5
                elif isinstance(raw_keep, bool) or isinstance(raw_keep, float):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "keep 必須為 1 至 100 的整數。"})
                    return
                else:
                    try:
                        if isinstance(raw_keep, str) and not raw_keep.strip().lstrip("+-").isdigit():
                            raise ValueError("not int")
                        keep = int(raw_keep)
                    except (TypeError, ValueError):
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "keep 必須為 1 至 100 的整數。"})
                        return
                if keep < 1 or keep > 100:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "keep 必須介於 1 至 100 之間。"})
                    return
                reports_base = self.ctx.reports_dir.resolve()
                with self.ctx.reports_lock:
                    active = self.ctx.jobs.active_write_job()
                    if active:
                        self._send_json(
                            HTTPStatus.CONFLICT,
                            {
                                "ok": False,
                                "error": f"已有寫入任務正在執行中（{active['kind']}: {active['id']}）",
                                "job_id": active["id"],
                                "active_job_id": active["id"],
                            },
                        )
                        return
                    report_entries: list[tuple[str, str, Path]] = []
                    try:
                        if reports_base.is_dir():
                            for entry in reports_base.iterdir():
                                if entry.name.startswith(".") or entry.is_symlink() or not entry.is_dir():
                                    continue
                                if not (
                                    (entry / "summary.json").is_file()
                                    or (entry / "report.html").is_file()
                                    or (entry / "diff.html").is_file()
                                ):
                                    continue
                                gen_at = ""
                                if (entry / "summary.json").is_file():
                                    doc = report_gen.load_json_safe(str(entry / "summary.json"))
                                    if isinstance(doc, dict):
                                        gen_at = str(doc.get("generated_at") or "")
                                report_entries.append((gen_at, entry.name, entry))
                        report_entries.sort(key=lambda x: (x[0], x[1]), reverse=True)
                        kept_entries = report_entries[:keep]
                        to_delete = report_entries[keep:]
                        deleted_names: list[str] = []
                        for _gen, dname, dpath in to_delete:
                            resolved_d = dpath.resolve()
                            if resolved_d.parent == reports_base:
                                shutil.rmtree(resolved_d)
                                deleted_names.append(dname)
                        report_gen.update_reports_index(str(self.ctx.reports_dir))
                    except OSError as exc:
                        self._send_json(
                            HTTPStatus.INTERNAL_SERVER_ERROR,
                            {"ok": False, "error": f"清理舊報告失敗：{exc}"},
                        )
                        return
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "deleted_count": len(deleted_names),
                        "kept_count": len(kept_entries),
                        "deleted": deleted_names,
                    },
                )
                return
            self._start_write_subprocess_job(
                kind="clean",
                title=f"安全清理：{target}/",
                cmd=[str(self.ctx.scanpack_sh), "auto", "clean", target],
            )
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "找不到指定 API 路徑。"})

    def _api_scan(self, body: dict) -> None:
        raw_mode = str(body.get("mode") or "").strip().lower()
        if raw_mode not in ("collected", "image", "tar", "local"):
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "無效的掃描模式，僅允許 collected、image 或 local。"})
            return

        try:
            engines = self._parse_engines(body.get("engines"))
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
            return
        if not engines:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "請至少選取一套掃描引擎（trivy / grype / osv）。"})
            return

        offline = bool(body.get("offline", False))
        raw_target = str(body.get("target") or "").strip()

        if raw_mode == "local":
            scan_mode = "local"
            safe_target = "/"
            label = "本機（/）"
        elif raw_mode == "collected":
            if raw_target.startswith("collected/"):
                raw_target = raw_target[len("collected/"):]
            if (
                not raw_target
                or "/" in raw_target
                or "\\" in raw_target
                or "\x00" in raw_target
                or raw_target in (".", "..")
                or ".." in raw_target
            ):
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"ok": False, "error": "掃描目標無效：collected 模式僅允許單層批次目錄名稱（不可含 '/' 或 '\\'）。"},
                )
                return
            try:
                resolved = self.ctx.resolve_safe_subpath(self.ctx.collected_dir, raw_target, allow_base=False)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"掃描目標無效：{exc}"})
                return
            if not resolved.is_dir():
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"找不到採集目錄：{raw_target}"})
                return
            scan_mode = "collected"
            safe_target = str(resolved)
            label = f"collected/{resolved.name}"
        else:
            if raw_target.startswith("images/"):
                raw_target = raw_target[len("images/"):]
            if not raw_target or raw_target in (".", "__all__"):
                resolved = self.ctx.images_dir
                tars = [p for p in resolved.iterdir() if p.is_file() and p.name.endswith(".tar")]
                if not tars:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "images/ 目錄內目前沒有任何 .tar 容器映像檔。"})
                    return
                label = "images/（全部 .tar）"
            else:
                try:
                    resolved = self.ctx.resolve_safe_subpath(self.ctx.images_dir, raw_target, allow_base=False)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"映像目標無效：{exc}"})
                    return
                if not resolved.is_file() or not resolved.name.endswith(".tar"):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"找不到 .tar 映像檔：{raw_target}"})
                    return
                label = f"images/{resolved.name}"
            scan_mode = "tar"
            safe_target = str(resolved)

        eng_csv = ",".join(engines)
        cmd = [str(self.ctx.scanpack_sh), "auto", "scan", scan_mode, safe_target, eng_csv]
        if offline:
            cmd.append("--offline")

        self._start_write_subprocess_job(
            kind="scan",
            title=f"掃描 {label}（{eng_csv}）",
            cmd=cmd,
            offline=offline,
            parse_report_dir=True,
        )

    @staticmethod
    def _parse_engines(raw, allow_osv_db: bool = False) -> list[str]:
        allowed = VALID_ENGINES + (("osv-db",) if allow_osv_db else ())
        allowed_label = "、".join(allowed)
        if raw is None:
            return []
        if isinstance(raw, str):
            stripped = raw.strip()
            if not stripped:
                return []
            parts = stripped.split(",")
            items = []
            for p in parts:
                tok = p.strip().lower()
                if not tok:
                    raise ValueError(f"engines 格式錯誤（不可含空白項目），僅支援 {allowed_label}。")
                items.append(tok)
        elif isinstance(raw, list):
            items = []
            for x in raw:
                if not isinstance(x, str):
                    raise ValueError(f"無效的掃描引擎項目：{x!r}（僅支援 {allowed_label}）。")
                tok = x.strip().lower()
                if not tok:
                    raise ValueError(f"engines 陣列不可包含空字串（僅支援 {allowed_label}）。")
                items.append(tok)
        else:
            raise ValueError(f"engines 參數格式錯誤，必須為字串或字串陣列（僅支援 {allowed_label}）。")
        out = []
        for e in items:
            if e not in allowed:
                raise ValueError(f"無效的掃描引擎 '{e}'（僅支援 {allowed_label}）。")
            if e not in out:
                out.append(e)
        return out

    def _start_write_subprocess_job(
        self,
        kind: str,
        title: str,
        cmd: list[str],
        offline: bool = False,
        parse_report_dir: bool = False,
    ) -> None:
        env = self.ctx.build_subprocess_env(offline=offline)
        try:
            job = self.ctx.jobs.start_subprocess_job(
                kind=kind,
                title=title,
                cmd=cmd,
                cwd=self.ctx.root_dir,
                env=env,
                parse_report_dir=parse_report_dir,
            )
            self._send_json(HTTPStatus.ACCEPTED, {"ok": True, "job": job})
        except JobConflictError as exc:
            self._send_json(
                HTTPStatus.CONFLICT,
                {
                    "ok": False,
                    "error": str(exc),
                    "job_id": exc.active_job_id,
                    "active_job_id": exc.active_job_id,
                },
            )


class ConsoleHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address, RequestHandlerClass, ctx: ConsoleContext):
        self.ctx = ctx
        super().__init__(server_address, RequestHandlerClass)


def build_startup_banner(ctx: ConsoleContext) -> list[str]:
    host_show = ctx.bind if ":" not in ctx.bind else f"[{ctx.bind}]"
    lines = [
        f"ucss-pack Web Console v{CONSOLE_VERSION} 已啟動：http://{host_show}:{ctx.port}/",
        f"工作根目錄：{ctx.root_dir}",
    ]
    if not ctx.loopback:
        lines.append("警告：目前綁定非迴環位址，HTTP 未加密，建議改用 SSH 通道（ssh -L）連線。")
        if ctx.auth_required and not ctx.auto_generated_token and len(ctx.token.strip()) < NON_LOOPBACK_TOKEN_LENGTH:
            lines.append(
                f"警告：對外開放時使用短於 {NON_LOOPBACK_TOKEN_LENGTH} 碼的自訂登入碼"
                f"（目前 {len(ctx.token.strip())} 碼）風險較高，建議至少 {NON_LOOPBACK_TOKEN_LENGTH} 碼或留空自動生成。"
            )
    if ctx.auth_required:
        lines.append("存取驗證：已啟用 Token 驗證")
        lines.append(f"ACCESS_TOKEN={ctx.token}")
    else:
        lines.append("存取驗證：本機 Loopback 免登入")
    return lines


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=f"ucss-pack v{CONSOLE_VERSION} Web Console")
    parser.add_argument("--bind", default="127.0.0.1", help="監聽位址（預設 127.0.0.1）")
    parser.add_argument("--port", type=int, default=18473, help="監聽埠號（1024–65535，預設 18473）")
    parser.add_argument("--token", default=None, help="選填存取 Token；非 loopback 綁定未指定時自動生成")
    parser.add_argument(
        "--allowed-host",
        action="append",
        default=[],
        help="額外允許的 Host 標頭名稱或 IP（可重複指定或以逗號分隔）",
    )
    parser.add_argument("--root", default=str(SCRIPT_DIR), help="ucss-pack 根目錄（預設為 web_console.py 所在目錄）")
    args = parser.parse_args(argv)

    if args.port < 1024 or args.port > 65535:
        print(f"錯誤：--port 必須介於 1024 至 65535（收到 {args.port}）。", file=sys.stderr)
        return 2

    root_dir = Path(args.root).resolve()
    if not root_dir.is_dir():
        print(f"錯誤：找不到指定的 --root 目錄：{root_dir}", file=sys.stderr)
        return 2

    raw_token = args.token if args.token is not None else (os.environ.get("UCSS_WEB_TOKEN") or None)
    ctx = ConsoleContext(
        root_dir=root_dir,
        bind=args.bind,
        port=args.port,
        token=raw_token,
        allowed_hosts=args.allowed_host,
    )
    try:
        srv = ConsoleHTTPServer((args.bind, args.port), ConsoleHandler, ctx)
    except OSError as exc:
        print(f"錯誤：無法於 {args.bind}:{args.port} 啟動伺服器：{exc}", file=sys.stderr)
        return 1

    for line in build_startup_banner(ctx):
        print(line, flush=True)

    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n收到中斷訊號，正在關閉 Web Console...", flush=True)
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
