#!/usr/bin/env python3
"""
ucss-pack v0.3.5 — collector.py
Pure Python standard-library SSH host inventory & read-only evidence collector.
- Zero external dependencies, SSH Key authentication only (no plaintext passwords).
- Safe atomic JSON writes (0600) and strict alias/path-traversal validation.
- Single-SSH read-only remote collection (GNU tar & Alpine BusyBox tar compatible).
- Importable module API for scanpack.sh and web_console.py, plus CLI subcommands.
"""
from __future__ import annotations

import argparse
import io
import json
import os
import posixpath
import re
import secrets
import shlex
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid
from datetime import datetime, timedelta, timezone

PACK_DIR = os.path.dirname(os.path.abspath(__file__))
if PACK_DIR not in sys.path:
    sys.path.insert(0, PACK_DIR)
import pro_probe  # noqa: E402

with open(pro_probe.__file__, encoding="ascii") as _f:
    _PRO_PROBE_SOURCE = _f.read()
TZ_TPE = timezone(timedelta(hours=8))

ALIAS_RE = re.compile(r"^[A-Za-z0-9._-]+$")
VALID_OS_FAMILIES = ("auto", "debian", "rhel", "alpine")
FORBIDDEN_SECRET_KEYS = ("password", "ssh_password", "passwd", "passphrase")

DEFAULT_SSH_KEY = "~/.ssh/id_ed25519"
SSH_CONNECT_TIMEOUT = 8
TEST_CMD_TIMEOUT = 15
COLLECT_CMD_TIMEOUT = 120

MAX_TAR_FILE_BYTES = 256 * 1024 * 1024
MAX_TAR_TOTAL_BYTES = 512 * 1024 * 1024
MAX_TAR_MEMBERS = 20000


class ValidationError(ValueError):
    """Raised when host inventory input fails security or schema validation."""


def now_tpe_str() -> str:
    return datetime.now(TZ_TPE).strftime("%Y-%m-%d %H:%M:%S CST (+0800)")


def now_tpe_stamp() -> str:
    return datetime.now(TZ_TPE).strftime("%Y%m%d-%H%M%S")


def get_inventory_path(path: str | None = None) -> str:
    if path:
        return os.path.abspath(path)
    env_p = os.environ.get("SCANPACK_INVENTORY_FILE", "").strip()
    if env_p:
        return os.path.abspath(env_p)
    inv_dir = os.environ.get("SCANPACK_INVENTORY_DIR", "").strip()
    if inv_dir:
        return os.path.join(os.path.abspath(inv_dir), "hosts.json")
    return os.path.join(PACK_DIR, "inventory", "hosts.json")


def get_collected_root(out_dir: str | None = None) -> str:
    if out_dir:
        return os.path.abspath(out_dir)
    env_c = os.environ.get("SCANPACK_COLLECTED_DIR", "").strip()
    if env_c:
        return os.path.abspath(env_c)
    return os.path.join(PACK_DIR, "collected")


def _check_safe_token(value: str, field_name: str, allow_spaces: bool = False) -> str:
    s = str(value or "").strip()
    if not s:
        return ""
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in s):
        raise ValidationError(f"欄位 {field_name} 不可包含控制字元或換行。")
    if s.startswith("-"):
        raise ValidationError(f"欄位 {field_name} 不可用 '-' 開頭（避免 SSH 參數注入）。")
    if not allow_spaces and any(ch.isspace() for ch in s):
        raise ValidationError(f"欄位 {field_name} 不可包含空白字元。")
    return s


def _clean_owner(raw) -> str:
    """Sanitize optional host owner/team string: strip control chars/newlines, max 120 chars."""
    if raw is None:
        return ""
    if not isinstance(raw, str):
        raise ValidationError("owner 必須為字串。")
    cleaned = "".join(
        " " if ch in ("\r", "\n", "\t") else ("" if (ord(ch) < 32 or ord(ch) == 127) else ch)
        for ch in raw
    )
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned[:120].strip()


def validate_alias(alias: str) -> str:
    a = str(alias or "").strip()
    if not a:
        raise ValidationError("alias 不可為空。")
    if ".." in a or a in (".", ".."):
        raise ValidationError("alias 不可包含 '..' 或 '.'（禁止路徑穿越）。")
    if not ALIAS_RE.match(a):
        raise ValidationError("alias 僅允許英數字、'.'、'_' 與 '-'。")
    return a


def normalize_app_paths(raw) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        items = [x.strip() for x in re.split(r"[\n,]+", raw) if x.strip()]
    elif isinstance(raw, list):
        items = [str(x).strip() for x in raw if str(x).strip()]
    else:
        raise ValidationError("app_paths 必須為字串陣列。")

    cleaned: list[str] = []
    seen = set()
    for p in items:
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in p):
            raise ValidationError(f"app_paths 路徑不可包含控制字元：{p!r}")
        if not p.startswith("/"):
            raise ValidationError(f"app_paths 必須為絕對路徑（以 '/' 開頭）：{p}")
        parts = [seg for seg in p.split("/") if seg]
        if not parts:
            raise ValidationError(f"app_paths 不可為根目錄 '/'：{p}")
        if ".." in parts or "." in parts:
            raise ValidationError(f"app_paths 不可包含 '..' 或 '.'：{p}")
        norm = "/" + "/".join(parts)  # normpath 會保留開頭的 "//"
        if norm in ("/", "//"):
            raise ValidationError(f"app_paths 不可為根目錄 '/'：{p}")
        if norm not in seen:
            seen.add(norm)
            cleaned.append(norm)
    return cleaned


def validate_host_entry(
    entry: dict,
    existing_hosts: list[dict] | None = None,
    current_id: str | None = None,
) -> dict:
    if not isinstance(entry, dict):
        raise ValidationError("主機資料必須為 JSON 物件。")

    for key in FORBIDDEN_SECRET_KEYS:
        if key in entry and entry[key] not in (None, ""):
            raise ValidationError("本工具僅支援 SSH Key 驗證，嚴禁傳入或儲存密碼欄位（password）。")
        if key in entry:
            raise ValidationError("嚴禁包含密碼欄位（password），本工具僅支援 SSH Key 驗證。")

    alias = validate_alias(entry.get("alias", ""))

    host_id = str(entry.get("id") or "").strip()
    if not host_id:
        host_id = f"host-{uuid.uuid4().hex[:10]}"
    else:
        if not ALIAS_RE.match(host_id) or ".." in host_id:
            raise ValidationError("id 僅允許英數字、'.'、'_' 與 '-'，且不可含 '..'。")

    host = _check_safe_token(entry.get("host", ""), "host")
    ssh_config_host = _check_safe_token(entry.get("ssh_config_host", ""), "ssh_config_host")
    if not host and not ssh_config_host:
        raise ValidationError("host 與 ssh_config_host 至少必須填寫一項。")

    user = _check_safe_token(entry.get("user", ""), "user")
    proxy_jump = _check_safe_token(entry.get("proxy_jump", ""), "proxy_jump")

    raw_port = entry.get("port", 22)
    if raw_port in (None, ""):
        port = 22
    elif isinstance(raw_port, bool):
        raise ValidationError("port 必須為 1 至 65535 的整數。")
    else:
        try:
            port = int(raw_port)
        except (TypeError, ValueError) as exc:
            raise ValidationError("port 必須為 1 至 65535 的整數。") from exc
    if port < 1 or port > 65535:
        raise ValidationError("port 必須介於 1 至 65535 之間。")

    if "ssh_key_path" in entry:
        raw_key = str(entry.get("ssh_key_path") or "").strip()
    else:
        raw_key = "" if ssh_config_host else DEFAULT_SSH_KEY
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_key):
        raise ValidationError("ssh_key_path 不可包含控制字元。")
    if raw_key.startswith("-"):
        raise ValidationError("ssh_key_path 不可用 '-' 開頭（避免 SSH 參數注入）。")

    os_family = str(entry.get("os_family") or "auto").strip().lower()
    if os_family not in VALID_OS_FAMILIES:
        raise ValidationError(f"os_family 僅支援 {', '.join(VALID_OS_FAMILIES)}。")

    app_paths = normalize_app_paths(entry.get("app_paths"))

    raw_enabled = entry.get("enabled", True)
    if isinstance(raw_enabled, bool):
        enabled = raw_enabled
    elif isinstance(raw_enabled, str):
        enabled = raw_enabled.strip().lower() not in ("false", "0", "no", "off")
    else:
        enabled = bool(raw_enabled)

    notes = str(entry.get("notes") or "").strip()
    owner = _clean_owner(entry.get("owner"))

    if existing_hosts:
        for h in existing_hosts:
            if current_id and h.get("id") == current_id:
                continue
            if h.get("alias") == alias:
                raise ValidationError(f"主機別名 '{alias}' 已存在。")
            if h.get("id") == host_id:
                raise ValidationError(f"主機 ID '{host_id}' 已存在。")

    return {
        "id": host_id,
        "alias": alias,
        "host": host,
        "port": port,
        "user": user,
        "ssh_key_path": raw_key,
        "ssh_config_host": ssh_config_host,
        "proxy_jump": proxy_jump,
        "os_family": os_family,
        "owner": owner,
        "app_paths": app_paths,
        "enabled": enabled,
        "notes": notes,
    }


def load_inventory(path: str | None = None) -> dict:
    inv_path = get_inventory_path(path)
    if not os.path.exists(inv_path):
        return {"schema_version": 1, "hosts": []}
    with open(inv_path, "r", encoding="utf-8") as f:
        raw = f.read().strip()
    if not raw:
        return {"schema_version": 1, "hosts": []}
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValidationError(f"主機清單 JSON 格式錯誤（{inv_path}）：{exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("hosts"), list):
        raise ValidationError(f"主機清單結構無效（{inv_path}）：缺少 hosts 陣列。")
    return {
        "schema_version": int(data.get("schema_version") or 1),
        "hosts": list(data["hosts"]),
    }


def save_inventory(data: dict, path: str | None = None) -> str:
    inv_path = get_inventory_path(path)
    parent = os.path.dirname(inv_path)
    os.makedirs(parent, mode=0o700, exist_ok=True)
    payload = {
        "schema_version": int(data.get("schema_version") or 1),
        "hosts": list(data.get("hosts") or []),
    }
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            dir=parent,
            prefix=".hosts.",
            suffix=".tmp",
            delete=False,
            encoding="utf-8",
        ) as f:
            tmp_path = f.name
            try:
                os.fchmod(f.fileno(), 0o600)
            except OSError:
                pass
            json.dump(payload, f, ensure_ascii=False, indent=2)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, inv_path)
        os.chmod(inv_path, 0o600)
    except Exception:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        raise
    return inv_path


def list_hosts(path: str | None = None, enabled_only: bool = False) -> list[dict]:
    inv = load_inventory(path)
    hosts = inv["hosts"]
    if enabled_only:
        hosts = [h for h in hosts if h.get("enabled", True)]
    return hosts


def get_host(alias_or_id: str, path: str | None = None) -> dict | None:
    key = str(alias_or_id or "").strip()
    if not key:
        return None
    for h in list_hosts(path):
        if h.get("alias") == key or h.get("id") == key:
            return h
    return None


def add_host(entry: dict, path: str | None = None) -> dict:
    inv = load_inventory(path)
    validated = validate_host_entry(entry, existing_hosts=inv["hosts"])
    inv["hosts"].append(validated)
    save_inventory(inv, path)
    return validated


def update_host(alias_or_id: str, patch: dict, path: str | None = None) -> dict:
    if not isinstance(patch, dict):
        raise ValidationError("更新資料必須為 JSON 物件。")
    for key in FORBIDDEN_SECRET_KEYS:
        if key in patch:
            raise ValidationError("本工具僅支援 SSH Key 驗證，嚴禁傳入或儲存密碼欄位（password）。")

    inv = load_inventory(path)
    idx = None
    for i, h in enumerate(inv["hosts"]):
        if h.get("alias") == alias_or_id or h.get("id") == alias_or_id:
            idx = i
            break
    if idx is None:
        raise ValidationError(f"找不到主機：{alias_or_id}")

    merged = dict(inv["hosts"][idx])
    for k, v in patch.items():
        if k == "id" and not v:
            continue
        merged[k] = v
    validated = validate_host_entry(merged, existing_hosts=inv["hosts"], current_id=inv["hosts"][idx].get("id"))
    inv["hosts"][idx] = validated
    save_inventory(inv, path)
    return validated


def delete_host(alias_or_id: str, path: str | None = None) -> dict:
    inv = load_inventory(path)
    for i, h in enumerate(inv["hosts"]):
        if h.get("alias") == alias_or_id or h.get("id") == alias_or_id:
            removed = inv["hosts"].pop(i)
            save_inventory(inv, path)
            return removed
    raise ValidationError(f"找不到主機：{alias_or_id}")


def _resolve_key_precheck(host_entry: dict) -> str | None:
    """Return error string if an explicitly configured ssh_key_path is missing."""
    raw_key = str(host_entry.get("ssh_key_path") or "").strip()
    if raw_key:
        expanded = os.path.expanduser(raw_key)
        if not os.path.isfile(expanded):
            return f"SSH 金鑰不存在：{expanded}"
    return None


def build_ssh_cmd(host_entry: dict) -> list[str]:
    cmd = [
        "ssh",
        "-o", "BatchMode=yes",
        "-o", f"ConnectTimeout={SSH_CONNECT_TIMEOUT}",
        "-o", "StrictHostKeyChecking=accept-new",
    ]

    raw_key = str(host_entry.get("ssh_key_path") or "").strip()
    if raw_key.startswith("-"):
        raise ValidationError("ssh_key_path 不可用 '-' 開頭（避免 SSH 參數注入）。")
    ssh_cfg = str(host_entry.get("ssh_config_host") or "").strip()

    if raw_key:
        expanded = os.path.expanduser(raw_key)
        if os.path.isfile(expanded):
            cmd.extend(["-i", expanded])
    elif not ssh_cfg:
        default_expanded = os.path.expanduser(DEFAULT_SSH_KEY)
        if os.path.isfile(default_expanded):
            cmd.extend(["-i", default_expanded])

    proxy_jump = str(host_entry.get("proxy_jump") or "").strip()
    if proxy_jump:
        cmd.extend(["-J", proxy_jump])

    raw_port = host_entry.get("port")
    if raw_port in (None, ""):
        port = 22
    elif isinstance(raw_port, bool):
        raise ValidationError("port 必須為 1 至 65535 的整數。")
    else:
        try:
            port = int(raw_port)
        except (TypeError, ValueError) as exc:
            raise ValidationError("port 必須為 1 至 65535 的整數。") from exc
    if port < 1 or port > 65535:
        raise ValidationError("port 必須介於 1 至 65535 之間。")

    if ssh_cfg:
        if raw_port not in (None, "") and port != 22:
            cmd.extend(["-p", str(port)])
        cmd.append(ssh_cfg)
    else:
        user = str(host_entry.get("user") or "").strip()
        host = str(host_entry.get("host") or "").strip()
        cmd.extend(["-p", str(port)])
        target = f"{user}@{host}" if user else host
        cmd.append(target)

    return cmd


def classify_ssh_error(stderr_text: str, returncode: int, key_path: str = "") -> str:
    low = (stderr_text or "").lower()
    if "no such file or directory" in low and ("identity" in low or key_path):
        return f"SSH 金鑰不存在：{os.path.expanduser(key_path) if key_path else stderr_text.strip()}"
    if "unprotected private key file" in low or "bad permissions" in low:
        return "SSH 私鑰權限過於寬鬆（請執行 chmod 600 保護私鑰）"
    if "permission denied" in low or "publickey" in low:
        return "SSH 權限拒絕（請確認公鑰已部署至遠端 authorized_keys 且使用者名稱正確）"
    if "timed out" in low or "operation timed out" in low:
        return "SSH 連線逾時（請確認目標主機 IP、Port、防火牆或 ProxyJump 設定）"
    if "host key verification failed" in low or "remote host identification has changed" in low:
        return "遠端主機指紋驗證失敗（~/.ssh/known_hosts 與遠端主機不符）"
    if any(msg in low for msg in (
        "connection refused",
        "no route to host",
        "network is unreachable",
        "could not resolve hostname",
        "name or service not known",
        "connection closed by remote host",
        "kex_exchange_identification",
    )):
        detail = stderr_text.strip().splitlines()[-1] if stderr_text.strip() else f"exit {returncode}"
        return f"無法連線至目標主機：{detail[:200]}"
    tail = stderr_text.strip()
    if tail:
        return f"SSH 執行失敗（exit {returncode}）：{tail[:240]}"
    return f"SSH 執行失敗（exit {returncode}）"


def _detect_os_from_os_release(os_rel_text: str) -> str:
    id_val = ""
    like_val = ""
    for ln in (os_rel_text or "").splitlines():
        if ln.startswith("ID="):
            id_val = ln.split("=", 1)[1].strip().strip('"').lower()
        elif ln.startswith("ID_LIKE="):
            like_val = ln.split("=", 1)[1].strip().strip('"').lower()
    joined = f"{id_val} {like_val}"
    if any(k in joined for k in ("ubuntu", "debian")):
        return "debian"
    if any(k in joined for k in ("rhel", "rocky", "centos", "fedora", "almalinux")):
        return "rhel"
    if "alpine" in joined:
        return "alpine"
    return "unknown"


def test_host(host_entry: dict, timeout: int = TEST_CMD_TIMEOUT) -> dict:
    t0 = time.monotonic()
    alias = str(host_entry.get("alias") or host_entry.get("host") or host_entry.get("ssh_config_host") or "unknown")

    key_err = _resolve_key_precheck(host_entry)
    if key_err:
        return {
            "alias": alias,
            "ok": False,
            "hostname": "",
            "kernel": "",
            "os_detected": "unknown",
            "os_pretty": "",
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "error": key_err,
        }

    ssh_cmd = build_ssh_cmd(host_entry) + ["sh", "-s"]
    remote_script = (
        "printf 'HOSTNAME=%s\\n' \"$(hostname 2>/dev/null || uname -n 2>/dev/null || echo unknown)\"\n"
        "printf 'KERNEL=%s\\n' \"$(uname -r 2>/dev/null || echo N/A)\"\n"
        "if [ -f /var/lib/dpkg/status ]; then\n"
        "  echo 'OS_FAM=debian'\n"
        "elif [ -d /var/lib/rpm ]; then\n"
        "  echo 'OS_FAM=rhel'\n"
        "elif [ -f /lib/apk/db/installed ]; then\n"
        "  echo 'OS_FAM=alpine'\n"
        "else\n"
        "  echo 'OS_FAM=unknown'\n"
        "fi\n"
        "if [ -f /etc/os-release ]; then\n"
        "  . /etc/os-release 2>/dev/null || true\n"
        "  printf 'OS_PRETTY=%s\\n' \"${PRETTY_NAME:-}\"\n"
        "fi\n"
    )
    try:
        proc = subprocess.run(
            ssh_cmd,
            input=remote_script,
            text=True,
            capture_output=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return {
            "alias": alias,
            "ok": False,
            "hostname": "",
            "kernel": "",
            "os_detected": "unknown",
            "os_pretty": "",
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "error": f"SSH 連線逾時（超過 {timeout} 秒）",
        }
    except FileNotFoundError:
        return {
            "alias": alias,
            "ok": False,
            "hostname": "",
            "kernel": "",
            "os_detected": "unknown",
            "os_pretty": "",
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "error": "本機找不到 ssh 指令。",
        }

    dur_ms = int((time.monotonic() - t0) * 1000)
    if proc.returncode != 0:
        return {
            "alias": alias,
            "ok": False,
            "hostname": "",
            "kernel": "",
            "os_detected": "unknown",
            "os_pretty": "",
            "duration_ms": dur_ms,
            "error": classify_ssh_error(proc.stderr, proc.returncode, str(host_entry.get("ssh_key_path") or "")),
        }

    kv = {}
    for ln in proc.stdout.splitlines():
        if "=" in ln:
            k, v = ln.split("=", 1)
            kv[k.strip()] = v.strip()

    return {
        "alias": alias,
        "ok": True,
        "hostname": kv.get("HOSTNAME", ""),
        "kernel": kv.get("KERNEL", ""),
        "os_detected": kv.get("OS_FAM", "unknown") or "unknown",
        "os_pretty": kv.get("OS_PRETTY", ""),
        "duration_ms": dur_ms,
        "error": "",
    }


def test_host_adhoc(raw_entry: dict, timeout: int = TEST_CMD_TIMEOUT) -> dict:
    """Validate an unsaved/editing host payload strictly (without duplicate alias check) and test SSH."""
    validated = validate_host_entry(raw_entry, existing_hosts=None)
    return test_host(validated, timeout=timeout)


def _select_target_hosts(aliases: list[str] | None, path: str | None = None) -> tuple[list[dict], list[dict]]:
    all_hosts = load_inventory(path)["hosts"]
    if aliases:
        by_alias = {h.get("alias"): h for h in all_hosts}
        by_id = {h.get("id"): h for h in all_hosts}
        selected = []
        missing = []
        for a in aliases:
            key = a.strip()
            if not key:
                continue
            h = by_alias.get(key) or by_id.get(key)
            if h:
                selected.append(h)
            else:
                missing.append(key)
        return selected, [{"alias": m, "error": f"主機清單中找不到別名：{m}"} for m in missing]
    return [h for h in all_hosts if h.get("enabled", True)], []


def test_hosts(aliases: list[str] | None = None, path: str | None = None) -> dict:
    selected, missing_errs = _select_target_hosts(aliases, path)
    results = []
    for err_item in missing_errs:
        results.append({
            "alias": err_item["alias"],
            "ok": False,
            "hostname": "",
            "kernel": "",
            "os_detected": "unknown",
            "os_pretty": "",
            "duration_ms": 0,
            "error": err_item["error"],
        })
    for h in selected:
        results.append(test_host(h))
    ok_cnt = sum(1 for r in results if r["ok"])
    fail_cnt = len(results) - ok_cnt
    return {
        "results": results,
        "success_count": ok_cnt,
        "failed_count": fail_cnt,
    }


_REMOTE_PY_TAR_SCRIPT = """
import os, stat, sys, tarfile

seen_dirs = set()

def is_pro_file(path):
    # Ubuntu Pro client data, credentials and logs, also when reached through a symlink
    name = os.path.basename(path)
    return "ubuntu-advantage" in path or name == "machine-token.json" or path.endswith("etc/apt/auth.conf") or name.startswith(("ubuntu-pro.log", "ubuntu-pro-client"))

def add_path(tf, rel_path):
    if is_pro_file(rel_path) or is_pro_file(os.path.realpath(rel_path)):
        return
    try:
        st = os.stat(rel_path)
    except OSError:
        return
    if stat.S_ISREG(st.st_mode):
        try:
            with open(rel_path, "rb") as f:
                ti = tf.gettarinfo(fileobj=f, arcname=rel_path)
                if ti is not None and ti.isreg():
                    tf.addfile(ti, f)
        except OSError:
            return
    elif stat.S_ISDIR(st.st_mode):
        key = (st.st_dev, st.st_ino)
        if key in seen_dirs:
            return
        seen_dirs.add(key)
        try:
            ti = tf.gettarinfo(rel_path, arcname=rel_path)
            if ti is not None and ti.isdir():
                tf.addfile(ti)
            entries = sorted(os.listdir(rel_path))
        except OSError:
            seen_dirs.discard(key)
            return
        for name in entries:
            if name in (".", ".."):
                continue
            add_path(tf, rel_path + "/" + name)
        seen_dirs.discard(key)

with tarfile.open(fileobj=sys.stdout.buffer, mode="w|gz", dereference=True) as tf:
    for raw in sys.argv[1:]:
        parts = [p for p in raw.split("/") if p and p != "."]
        if not parts or ".." in parts:
            continue
        add_path(tf, "/".join(parts))
sys.stdout.buffer.flush()
""".strip()


def _build_remote_collect_script(nonce: str, app_paths: list[str], pro_root: str = "") -> str:
    # pro_root is for tests only (fake filesystem); real collection leaves it empty.
    pro_cmd = "python3 -I -B -c " + shlex.quote(_PRO_PROBE_SOURCE)
    if pro_root:
        pro_cmd += " " + shlex.quote(pro_root)
    quoted_apps = " ".join(shlex.quote(p) for p in app_paths) if app_paths else ""
    return f"""#!/bin/sh
emit_sec() {{
  printf '===UCSS_META_{nonce}:%s===\\n' "$1"
}}

emit_sec hostname
hostname 2>/dev/null || uname -n 2>/dev/null || true

emit_sec os_detected
if [ -f /var/lib/dpkg/status ]; then
  echo debian
elif [ -d /var/lib/rpm ]; then
  echo rhel
elif [ -f /lib/apk/db/installed ]; then
  echo alpine
else
  echo unknown
fi

emit_sec uname_r
uname -r 2>/dev/null || true

emit_sec machine_id
cat /etc/machine-id 2>/dev/null || true

emit_sec os_release
cat /etc/os-release 2>/dev/null || true

emit_sec lsmod
lsmod 2>/dev/null || true

emit_sec reboot_required
if [ -e /var/run/reboot-required ]; then
  if [ -s /var/run/reboot-required ]; then
    cat /var/run/reboot-required 2>/dev/null || echo "reboot required"
  else
    echo "reboot required"
  fi
fi

emit_sec livepatch
if command -v canonical-livepatch >/dev/null 2>&1; then
  canonical-livepatch status 2>&1 || true
fi

emit_sec pro_status
if command -v python3 >/dev/null 2>&1; then
  {pro_cmd} </dev/null 2>/dev/null || true
fi

printf '===UCSS_TAR_BEGIN_{nonce}===\\n'

# root is empty in real use (tests point it at a fake filesystem)
root={shlex.quote(pro_root)}
set --
for p in /etc/os-release /etc/machine-id /var/run/reboot-required /var/run/reboot-required.pkgs; do
  if [ ! -L "$root$p" ] && [ -r "$root$p" ] && [ -f "$root$p" ]; then
    set -- "$@" "${{p#/}}"
  fi
done

if [ ! -L "$root/var/lib/dpkg/status" ] && [ -r "$root/var/lib/dpkg/status" ] && [ -f "$root/var/lib/dpkg/status" ]; then
  set -- "$@" "var/lib/dpkg/status"
fi

for p in /var/lib/rpm/rpmdb.sqlite /var/lib/rpm/rpmdb.sqlite-shm /var/lib/rpm/rpmdb.sqlite-wal; do
  if [ ! -L "$root$p" ] && [ -r "$root$p" ] && [ -f "$root$p" ]; then
    set -- "$@" "${{p#/}}"
  fi
done
if [ ! -f "$root/var/lib/rpm/rpmdb.sqlite" ]; then
  for p in /var/lib/rpm/Packages /var/lib/rpm/Packages.db; do
    if [ ! -L "$root$p" ] && [ -r "$root$p" ] && [ -f "$root$p" ]; then
      set -- "$@" "${{p#/}}"
    fi
  done
fi

if [ ! -L "$root/lib/apk/db/installed" ] && [ -r "$root/lib/apk/db/installed" ] && [ -f "$root/lib/apk/db/installed" ]; then
  set -- "$@" "lib/apk/db/installed"
fi

# Ubuntu Pro client data (account, contract, credentials) must never be packed, even via
# app_paths or symlinks. Only hosts that have the client need the extra tar options.
has_pro=
# Old apt keeps the Pro credentials in /etc/apt/auth.conf itself.
for p in "$root"/var/lib/ubuntu-advantage "$root"/etc/ubuntu-advantage "$root"/etc/apt/auth.conf \
  "$root"/etc/apt/auth.conf.d/90ubuntu-advantage "$root"/var/log/ubuntu-advantage* "$root"/var/log/ubuntu-pro*; do
  [ -e "$p" ] && has_pro=1
done

for p in {quoted_apps}; do
  if [ -d "$root$p" ]; then
    real=$(cd -P -- "$root$p" 2>/dev/null && pwd -P)
  else
    real=$(cd -P -- "$(dirname -- "$root$p")" 2>/dev/null && pwd -P)/$(basename -- "$p")
  fi
  case "$real" in
    *ubuntu-advantage*|*/machine-token.json|*/etc/apt/auth.conf|*/ubuntu-pro.log*|*/ubuntu-pro-client*) continue ;;
  esac
  if [ ! -L "$root$p" ] && [ -r "$root$p" ] && [ -f "$root$p" ]; then
    set -- "$@" "${{p#/}}"
  elif [ ! -L "$root$p" ] && [ -r "$root$p" ] && [ -d "$root$p" ]; then
    set -- "$@" "${{p#/}}"
  fi
done

if [ "$#" -gt 0 ]; then
  if command -v tar >/dev/null 2>&1; then
    if [ -n "$has_pro" ]; then
      tar -C "$root/" --exclude='*ubuntu-advantage*' --exclude='*machine-token.json' --exclude='*etc/apt/auth.conf' --exclude='*ubuntu-pro.log*' --exclude='*ubuntu-pro-client*' -czf - "$@"
    else
      tar -C "$root/" -czf - "$@"
    fi
  elif command -v python3 >/dev/null 2>&1; then
    (
      cd "$root/" && python3 - "$@" <<'UCSS_PY_TAR_EOF'
{_REMOTE_PY_TAR_SCRIPT}
UCSS_PY_TAR_EOF
    )
  else
    printf '%s\n' '遠端主機同時缺少 tar 與 python3，無法打包串流採集' >&2
    exit 1
  fi
fi
"""


def _parse_metadata_sections(meta_text: str, nonce: str) -> dict[str, str]:
    prefix = f"===UCSS_META_{nonce}:"
    sections: dict[str, list[str]] = {}
    cur_key: str | None = None
    for line in meta_text.splitlines(keepends=True):
        if line.startswith(prefix) and line.rstrip("\r\n").endswith("==="):
            cur_key = line.rstrip("\r\n")[len(prefix):-3]
            sections.setdefault(cur_key, [])
        elif cur_key is not None:
            sections[cur_key].append(line)
    return {k: "".join(v) for k, v in sections.items()}


def _safe_extract_tar_bytes(tar_bytes: bytes, dest_dir: str) -> int:
    if not tar_bytes:
        return 0
    real_base = os.path.realpath(dest_dir)
    extracted_files = 0
    member_count = 0
    total_bytes = 0
    created_files: list[str] = []
    created_dirs: list[str] = []

    def _ensure_dir(dir_path: str) -> None:
        if os.path.isdir(dir_path):
            return
        missing: list[str] = []
        cur = dir_path
        while cur and not os.path.exists(cur):
            missing.append(cur)
            parent = os.path.dirname(cur)
            if parent == cur:
                break
            cur = parent
        os.makedirs(dir_path, mode=0o755, exist_ok=True)
        for d in reversed(missing):
            if d not in created_dirs:
                created_dirs.append(d)

    def _cleanup_partial() -> None:
        for fpath in reversed(created_files):
            try:
                if os.path.lexists(fpath):
                    os.unlink(fpath)
            except OSError:
                pass
        for dpath in reversed(created_dirs):
            try:
                if os.path.isdir(dpath):
                    os.rmdir(dpath)
            except OSError:
                pass

    try:
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tf:
            for member in tf:
                member_count += 1
                if member_count > MAX_TAR_MEMBERS:
                    raise ValidationError(f"封存檔成員數量超過上限（最多 {MAX_TAR_MEMBERS} 個）。")

                raw_name = member.name
                if not raw_name or raw_name in (".", "./"):
                    continue
                if raw_name.startswith("/") or os.path.isabs(raw_name):
                    raise ValidationError(f"拒絕解壓絕對路徑成員：{raw_name}")
                norm_name = raw_name[2:] if raw_name.startswith("./") else raw_name
                if not norm_name or norm_name == ".":
                    continue
                parts = norm_name.split("/")
                if any(p in ("", "..", ".") for p in parts):
                    raise ValidationError(f"拒絕解壓不安全路徑成員：{raw_name}")
                if member.issym() or member.islnk() or member.ischr() or member.isblk() or member.isfifo() or member.isdev():
                    raise ValidationError(f"拒絕解壓非一般檔案／危險連結或裝置節點：{raw_name}")
                if not (member.isreg() or member.isdir()):
                    raise ValidationError(f"拒絕解壓未知類型成員：{raw_name}")

                target_path = os.path.join(real_base, *parts)
                real_target = os.path.realpath(target_path)
                if os.path.commonpath([real_base, real_target]) != real_base:
                    raise ValidationError(f"偵測到路徑穿越企圖：{raw_name}")

                if member.isdir():
                    _ensure_dir(target_path)
                else:
                    if member.size < 0 or member.size > MAX_TAR_FILE_BYTES:
                        raise ValidationError(
                            f"封存檔單檔大小超過上限（{raw_name}: {member.size} bytes，上限 {MAX_TAR_FILE_BYTES} bytes）。"
                        )
                    if total_bytes + member.size > MAX_TAR_TOTAL_BYTES:
                        raise ValidationError(
                            f"封存檔解壓總量超過上限（上限 {MAX_TAR_TOTAL_BYTES} bytes）。"
                        )
                    _ensure_dir(os.path.dirname(target_path))
                    src_f = tf.extractfile(member)
                    if src_f is None:
                        continue
                    file_bytes = 0
                    created_files.append(target_path)
                    with src_f, open(target_path, "wb") as out_f:
                        while True:
                            chunk = src_f.read(65536)
                            if not chunk:
                                break
                            file_bytes += len(chunk)
                            total_bytes += len(chunk)
                            if file_bytes > MAX_TAR_FILE_BYTES:
                                raise ValidationError(
                                    f"封存檔單檔大小超過上限（{raw_name}，上限 {MAX_TAR_FILE_BYTES} bytes）。"
                                )
                            if total_bytes > MAX_TAR_TOTAL_BYTES:
                                raise ValidationError(
                                    f"封存檔解壓總量超過上限（上限 {MAX_TAR_TOTAL_BYTES} bytes）。"
                                )
                            out_f.write(chunk)
                    os.chmod(target_path, 0o644)
                    extracted_files += 1
    except Exception:
        _cleanup_partial()
        raise
    return extracted_files


def _write_meta_file(host_dir: str, rel_path: str, content: str) -> bool:
    full = os.path.join(host_dir, rel_path)
    os.makedirs(os.path.dirname(full), mode=0o755, exist_ok=True)
    with open(full, "w", encoding="utf-8") as f:
        f.write(content)
    os.chmod(full, 0o644)
    return True


def _collect_single_host(host_entry: dict, batch_dir: str) -> dict:
    t0 = time.monotonic()
    alias = validate_alias(host_entry.get("alias", ""))

    key_err = _resolve_key_precheck(host_entry)
    if key_err:
        return {
            "alias": alias,
            "ok": False,
            "os_detected": "unknown",
            "files_count": 0,
            "error": key_err,
            "duration_ms": int((time.monotonic() - t0) * 1000),
        }

    nonce = secrets.token_hex(8)
    app_paths = normalize_app_paths(host_entry.get("app_paths"))
    script = _build_remote_collect_script(nonce, app_paths)
    ssh_cmd = build_ssh_cmd(host_entry) + ["sh", "-s"]

    try:
        proc = subprocess.run(
            ssh_cmd,
            input=script.encode("utf-8"),
            capture_output=True,
            timeout=COLLECT_CMD_TIMEOUT,
        )
    except subprocess.TimeoutExpired:
        return {
            "alias": alias,
            "ok": False,
            "os_detected": "unknown",
            "files_count": 0,
            "error": f"SSH 採集逾時（超過 {COLLECT_CMD_TIMEOUT} 秒）",
            "duration_ms": int((time.monotonic() - t0) * 1000),
        }
    except FileNotFoundError:
        return {
            "alias": alias,
            "ok": False,
            "os_detected": "unknown",
            "files_count": 0,
            "error": "本機找不到 ssh 指令。",
            "duration_ms": int((time.monotonic() - t0) * 1000),
        }

    dur_ms = int((time.monotonic() - t0) * 1000)
    stderr_text = proc.stderr.decode("utf-8", errors="replace")
    if proc.returncode != 0:
        return {
            "alias": alias,
            "ok": False,
            "os_detected": "unknown",
            "files_count": 0,
            "error": classify_ssh_error(stderr_text, proc.returncode, str(host_entry.get("ssh_key_path") or "")),
            "duration_ms": dur_ms,
        }

    marker = f"===UCSS_TAR_BEGIN_{nonce}===\n".encode("ascii")
    idx = proc.stdout.find(marker)
    if idx == -1:
        return {
            "alias": alias,
            "ok": False,
            "os_detected": "unknown",
            "files_count": 0,
            "error": "遠端輸出格式異常（找不到採集串流分界標記）。",
            "duration_ms": dur_ms,
        }

    meta_text = proc.stdout[:idx].decode("utf-8", errors="replace")
    tar_bytes = proc.stdout[idx + len(marker):]
    meta = _parse_metadata_sections(meta_text, nonce)

    host_dir = os.path.join(batch_dir, alias)
    os.makedirs(host_dir, mode=0o755, exist_ok=True)

    try:
        files_count = _safe_extract_tar_bytes(tar_bytes, host_dir)
    except (ValidationError, tarfile.TarError, EOFError, OSError) as exc:
        return {
            "alias": alias,
            "ok": False,
            "os_detected": "unknown",
            "files_count": 0,
            "error": f"封存檔安全解壓失敗：{exc}",
            "duration_ms": int((time.monotonic() - t0) * 1000),
        }

    # Ensure meta/* files are written locally (zero remote temp files)
    if meta.get("uname_r", "").strip():
        _write_meta_file(host_dir, "meta/uname_r", meta["uname_r"].strip() + "\n")
        files_count += 1
    if meta.get("machine_id", "").strip():
        _write_meta_file(host_dir, "meta/machine_id", meta["machine_id"].strip() + "\n")
        files_count += 1
        etc_mid = os.path.join(host_dir, "etc", "machine-id")
        if not os.path.isfile(etc_mid):
            _write_meta_file(host_dir, "etc/machine-id", meta["machine_id"].strip() + "\n")
            files_count += 1
    if meta.get("lsmod", "").strip():
        _write_meta_file(host_dir, "meta/lsmod", meta["lsmod"])
        files_count += 1
    if meta.get("reboot_required", "").strip():
        _write_meta_file(host_dir, "meta/reboot_required", meta["reboot_required"])
        files_count += 1
    if meta.get("livepatch", "").strip():
        _write_meta_file(host_dir, "meta/livepatch", meta["livepatch"])
        files_count += 1

    if "pro_status" in meta:
        # Re-validate on the collecting side; unknown fields are dropped, bad data becomes {}.
        try:
            pro = pro_probe.sanitize(json.loads(meta["pro_status"]))
        except Exception:
            pro = {}
        if pro:
            pro["collected_at"] = now_tpe_str()[:10]
        _write_meta_file(host_dir, "meta/pro_status.json", json.dumps(pro) + "\n")
        files_count += 1

    etc_osrel = os.path.join(host_dir, "etc", "os-release")
    if meta.get("os_release", "").strip() and not os.path.isfile(etc_osrel):
        _write_meta_file(host_dir, "etc/os-release", meta["os_release"])
        files_count += 1

    os_detected = (meta.get("os_detected") or "").strip()
    if not os_detected or os_detected == "unknown":
        os_detected = _detect_os_from_os_release(meta.get("os_release", ""))
    cfg_os = str(host_entry.get("os_family") or "auto").strip().lower()
    if os_detected == "unknown" and cfg_os != "auto":
        os_detected = cfg_os

    host_info = {
        "alias": alias,
        "host": str(host_entry.get("host") or "").strip() or str(host_entry.get("ssh_config_host") or "").strip(),
        "port": int(host_entry.get("port") or 22),
        "user": str(host_entry.get("user") or "").strip(),
        "owner": _clean_owner(host_entry.get("owner")),
        "notes": str(host_entry.get("notes") or "").strip(),
        "os_family": cfg_os or "auto",
    }
    _write_meta_file(host_dir, "meta/host_info.json", json.dumps(host_info, ensure_ascii=False, indent=2) + "\n")
    files_count += 1

    return {
        "alias": alias,
        "ok": True,
        "os_detected": os_detected,
        "files_count": files_count,
        "error": "",
        "duration_ms": int((time.monotonic() - t0) * 1000),
    }


def collect_hosts(
    aliases: list[str] | None = None,
    out_dir: str | None = None,
    progress_cb=None,
    path: str | None = None,
) -> dict:
    started_at = now_tpe_str()
    batch_dir = os.path.abspath(out_dir) if out_dir else os.path.join(get_collected_root(), now_tpe_stamp())
    os.makedirs(batch_dir, mode=0o755, exist_ok=True)

    selected, missing_errs = _select_target_hosts(aliases, path)
    results = []
    total = len(missing_errs) + len(selected)

    for idx, err_item in enumerate(missing_errs, start=1):
        res = {
            "alias": err_item["alias"],
            "ok": False,
            "os_detected": "unknown",
            "files_count": 0,
            "error": err_item["error"],
            "duration_ms": 0,
        }
        results.append(res)
        if progress_cb:
            try:
                progress_cb(idx, total, err_item["alias"], "done", res)
            except Exception:
                pass

    offset = len(missing_errs)
    for idx, h in enumerate(selected, start=offset + 1):
        alias = str(h.get("alias") or "")
        if progress_cb:
            try:
                progress_cb(idx, total, alias, "collecting", None)
            except Exception:
                pass
        res = _collect_single_host(h, batch_dir)
        results.append(res)
        if progress_cb:
            try:
                progress_cb(idx, total, alias, "done", res)
            except Exception:
                pass

    finished_at = now_tpe_str()
    ok_cnt = sum(1 for r in results if r["ok"])
    fail_cnt = len(results) - ok_cnt

    return {
        "out_dir": batch_dir,
        "started_at": started_at,
        "finished_at": finished_at,
        "results": results,
        "success_count": ok_cnt,
        "failed_count": fail_cnt,
    }


def _emit_json(obj: dict | list):
    print(json.dumps(obj, ensure_ascii=False, indent=2))


def _cli_main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ucss-pack SSH 機器清單與唯讀採集工具")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_list = sub.add_parser("list", help="列出主機清單")
    p_list.add_argument("--enabled-only", action="store_true")
    p_list.add_argument("--json", action="store_true")

    p_add = sub.add_parser("add", help="新增主機")
    p_add.add_argument("--id", default="")
    p_add.add_argument("--alias", required=True)
    p_add.add_argument("--host", default="")
    p_add.add_argument("--port", type=int, default=22)
    p_add.add_argument("--user", default="")
    p_add.add_argument("--ssh-key-path", default=None)
    p_add.add_argument("--ssh-config-host", default="")
    p_add.add_argument("--proxy-jump", default="")
    p_add.add_argument("--os-family", default="auto", choices=VALID_OS_FAMILIES)
    p_add.add_argument("--owner", default="")
    p_add.add_argument("--app-paths", default="")
    p_add.add_argument("--disabled", action="store_true")
    p_add.add_argument("--notes", default="")
    p_add.add_argument("--password", default=None, help=argparse.SUPPRESS)
    p_add.add_argument("--json", action="store_true")

    p_upd = sub.add_parser("update", help="更新主機")
    p_upd.add_argument("target", help="主機 alias 或 id")
    p_upd.add_argument("--alias", default=None)
    p_upd.add_argument("--host", default=None)
    p_upd.add_argument("--port", type=int, default=None)
    p_upd.add_argument("--user", default=None)
    p_upd.add_argument("--ssh-key-path", default=None)
    p_upd.add_argument("--ssh-config-host", default=None)
    p_upd.add_argument("--proxy-jump", default=None)
    p_upd.add_argument("--os-family", default=None, choices=VALID_OS_FAMILIES)
    p_upd.add_argument("--owner", default=None)
    p_upd.add_argument("--app-paths", default=None)
    grp_en = p_upd.add_mutually_exclusive_group()
    grp_en.add_argument("--enabled", action="store_true", default=None)
    grp_en.add_argument("--disabled", action="store_true", default=None)
    p_upd.add_argument("--notes", default=None)
    p_upd.add_argument("--password", default=None, help=argparse.SUPPRESS)
    p_upd.add_argument("--json", action="store_true")

    p_del = sub.add_parser("delete", help="刪除主機")
    p_del.add_argument("target", help="主機 alias 或 id")
    p_del.add_argument("--json", action="store_true")

    p_test = sub.add_parser("test", help="測試 SSH 連線")
    p_test.add_argument("--hosts", default="", help="逗號分隔的主機別名清單")
    p_test.add_argument("--json", action="store_true")

    p_col = sub.add_parser("collect", help="執行唯讀 SSH 採集")
    p_col.add_argument("--hosts", default="", help="逗號分隔的主機別名清單")
    p_col.add_argument("--out", default="", help="輸出目錄（預設 collected/<timestamp>/）")
    p_col.add_argument("--allow-partial", action="store_true", help="允許部分主機失敗（只要至少 1 台成功即回傳 exit 0）")
    p_col.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    use_json = bool(getattr(args, "json", False))

    try:
        if args.cmd == "list":
            hosts = list_hosts(enabled_only=args.enabled_only)
            if use_json:
                _emit_json({"schema_version": 1, "hosts": hosts})
            else:
                if not hosts:
                    print("目前尚未設定任何主機。")
                for h in hosts:
                    mark = "啟用" if h.get("enabled", True) else "停用"
                    port = h.get("port", 22)
                    if h.get("ssh_config_host"):
                        target = f"{h['ssh_config_host']} (port {port})"
                    else:
                        target = f"{h.get('user') or ''}@{h.get('host')}:{port}".lstrip("@")
                    jp = f" [via {h['proxy_jump']}]" if h.get("proxy_jump") else ""
                    print(f"- {h['alias']} ({mark}) -> {target}{jp} | os={h.get('os_family','auto')}")
            return 0

        if args.cmd == "add":
            entry = {
                "id": args.id,
                "alias": args.alias,
                "host": args.host,
                "port": args.port,
                "user": args.user,
                "ssh_config_host": args.ssh_config_host,
                "proxy_jump": args.proxy_jump,
                "os_family": args.os_family,
                "owner": args.owner,
                "app_paths": args.app_paths,
                "enabled": not args.disabled,
                "notes": args.notes,
            }
            if args.ssh_key_path is not None:
                entry["ssh_key_path"] = args.ssh_key_path
            if args.password is not None:
                entry["password"] = args.password
            created = add_host(entry)
            if use_json:
                _emit_json({"ok": True, "host": created})
            else:
                print(f"已新增主機：{created['alias']} ({created['id']})")
            return 0

        if args.cmd == "update":
            patch = {}
            for fld in ("alias", "host", "port", "user", "ssh_key_path", "ssh_config_host", "proxy_jump", "os_family", "owner", "app_paths", "notes"):
                val = getattr(args, fld)
                if val is not None:
                    patch[fld] = val
            if args.enabled:
                patch["enabled"] = True
            elif args.disabled:
                patch["enabled"] = False
            if args.password is not None:
                patch["password"] = args.password
            updated = update_host(args.target, patch)
            if use_json:
                _emit_json({"ok": True, "host": updated})
            else:
                print(f"已更新主機：{updated['alias']}")
            return 0

        if args.cmd == "delete":
            removed = delete_host(args.target)
            if use_json:
                _emit_json({"ok": True, "deleted": removed})
            else:
                print(f"已刪除主機：{removed['alias']}")
            return 0

        if args.cmd == "test":
            aliases = [x.strip() for x in args.hosts.split(",") if x.strip()] if args.hosts else None
            res = test_hosts(aliases=aliases)
            if use_json:
                _emit_json(res)
            else:
                if not res["results"]:
                    print("沒有可測試的啟用主機。")
                for r in res["results"]:
                    status = "PASS" if r["ok"] else "FAIL"
                    detail = f"{r['os_detected']} | kernel={r['kernel']} | {r['duration_ms']}ms" if r["ok"] else r["error"]
                    print(f"[{status}] {r['alias']}: {detail}")
            return 0 if res["failed_count"] == 0 and len(res["results"]) > 0 else 1

        if args.cmd == "collect":
            aliases = [x.strip() for x in args.hosts.split(",") if x.strip()] if args.hosts else None
            res = collect_hosts(aliases=aliases, out_dir=(args.out or None))
            if use_json:
                _emit_json(res)
            else:
                print(f"輸出目錄：{res['out_dir']}")
                for r in res["results"]:
                    status = "OK" if r["ok"] else "FAIL"
                    detail = f"os={r['os_detected']} files={r['files_count']} ({r['duration_ms']}ms)" if r["ok"] else r["error"]
                    print(f"[{status}] {r['alias']}: {detail}")
                print(f"完成：成功 {res['success_count']} 台，失敗 {res['failed_count']} 台")
            if args.allow_partial:
                return 0 if res["success_count"] > 0 else 1
            return 0 if res["failed_count"] == 0 and res["success_count"] > 0 else 1

    except ValidationError as exc:
        if use_json:
            _emit_json({"ok": False, "error": str(exc)})
        else:
            print(f"錯誤：{exc}", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    sys.exit(_cli_main())
