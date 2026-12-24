# ucss-pack: read-only Ubuntu Pro status probe.
# The source of this file is sent to target hosts via `python3 -I -B -c`, so it must stay
# ASCII only and Python 3.4 compatible. It never runs pro/ua, never writes files, and only
# the filtered fields below may leave the host (no token, account, contract or machine id).
import datetime
import errno
import io
import json
import os
import re
import subprocess
import sys

PUBLIC_TOKEN_SINCE = (27, 11)
SERVICE_STATES = ("enabled", "disabled", "n/a", "unknown")
BASES = ("token_file", "status_cache", "no_client", "version_rule", "none")


def _read(path):
    """Return ("ok" | "absent" | "error", text)."""
    try:
        with io.open(path, "r", encoding="utf-8", errors="replace") as f:
            return "ok", f.read(1048576)
    except (IOError, OSError) as e:
        return ("absent" if e.errno == errno.ENOENT else "error"), ""


def _json_dict(text):
    try:
        obj = json.loads(text)
    except Exception:
        return None
    return obj if isinstance(obj, dict) else None


def _date(value):
    m = re.match(r"\d{4}-\d{2}-\d{2}", value) if isinstance(value, str) else None
    if not m:
        return None
    try:
        datetime.datetime.strptime(m.group(0), "%Y-%m-%d")
    except ValueError:
        return None
    return m.group(0)


def _major_minor(version):
    m = re.match(r"(?:\d+:)?(\d+)(?:\.(\d+))?", version or "")
    return (int(m.group(1)), int(m.group(2) or 0)) if m else None


def _client(root):
    """Return (installed: True | False | None, version or None) from dpkg."""
    try:
        with open(os.devnull, "r+b") as null:
            p = subprocess.Popen(
                [os.path.join(root, "usr/bin/dpkg-query"), "-W",
                 "-f=${Package}\\t${Status}\\t${Version}\\n",
                 "ubuntu-advantage-tools", "ubuntu-pro-client"],
                stdin=null, stdout=subprocess.PIPE, stderr=null)
            out = p.communicate(timeout=20)[0].decode("ascii", "replace")
        if p.returncode not in (0, 1):  # 1 = some package not found
            return None, None
    except Exception:
        return None, None
    installed = False
    versions = []
    unsure = False
    for line in out.splitlines():
        cols = line.split("\t")
        state = cols[1].split()[-1:] if len(cols) == 3 else []
        if state and state[0] not in ("installed", "not-installed", "config-files"):
            unsure = True  # half-configured, unpacked, triggers-pending...
        if state == ["installed"]:
            installed = True
            if _major_minor(cols[2]):
                versions.append(cols[2])
    return (None if unsure and not installed else installed), (max(versions, key=_major_minor) if versions else None)


def _source_active(path, text):
    if path.endswith(".list"):
        return any(re.match(r"\s*deb\s", line) for line in text.splitlines())
    lines = [ln for ln in text.splitlines() if not ln.startswith("#")]
    for stanza in re.split(r"\n[ \t]*\n", "\n".join(lines)):
        if (re.search(r"(?im)^uris:", stanza)
                and not re.search(r"(?im)^enabled:[ \t]*(no|false|off|0)[ \t]*$", stanza)):
            return True
    return False


def _service(root, name, status):
    unreadable = False
    for ext in (".list", ".sources"):
        path = os.path.join(root, "etc/apt/sources.list.d/ubuntu-" + name + ext)
        state, text = _read(path)
        if state == "ok" and _source_active(path, text):
            return "enabled"
        unreadable = unreadable or state == "error"
    if unreadable:
        return "unknown"
    services = status.get("services")
    for item in services if isinstance(services, list) else []:
        if isinstance(item, dict) and item.get("name") == name and item.get("status") == "n/a":
            return "n/a"
    return "disabled"


def probe(root="/"):
    base = os.path.join(root, "var/lib/ubuntu-advantage")
    token_state, token_text = _read(os.path.join(base, "machine-token.json"))
    token = _json_dict(token_text) if token_state == "ok" else None
    status = _json_dict(_read(os.path.join(base, "status.json"))[1]) or {}
    installed, version = _client(root)
    mm = _major_minor(version)
    res = {"v": 1, "client_version": version, "attached": None, "expires": None,
           "esm_infra": "unknown", "esm_apps": "unknown", "basis": "none"}
    if token is not None:
        res.update(attached=True, basis="token_file")
        try:
            res["expires"] = _date(token["machineTokenInfo"]["contractInfo"]["effectiveTo"])
        except (KeyError, TypeError):
            pass
    elif (token_state == "absent" and status.get("attached") is True
          and mm and mm < PUBLIC_TOKEN_SINCE):
        res.update(attached=True, basis="status_cache")
    elif (token_state != "absent" or status.get("attached") is True
          or os.path.exists(os.path.join(base, "private", "machine-token.json"))):
        pass  # evidence is broken or contradictory: stay unknown
    elif installed is False:
        res.update(attached=False, basis="no_client")
    elif mm and mm >= PUBLIC_TOKEN_SINCE:
        res.update(attached=False, basis="version_rule")
    if res["attached"] is False:
        res.update(esm_infra="disabled", esm_apps="disabled")
    elif res["attached"]:
        res.update(esm_infra=_service(root, "esm-infra", status),
                   esm_apps=_service(root, "esm-apps", status))
    return res


def sanitize(obj):
    """Whitelist fields and types. Return a clean dict, or {} when the data is not usable."""
    if not isinstance(obj, dict) or type(obj.get("v")) is not int or obj["v"] != 1:
        return {}
    version = obj.get("client_version")
    if not (isinstance(version, str) and re.match(r"[0-9A-Za-z.+~:-]{1,40}\Z", version)):
        version = None
    attached = obj.get("attached")
    clean = {"v": 1, "client_version": version,
             "attached": attached if isinstance(attached, bool) else None,
             "expires": _date(obj.get("expires"))}
    for key in ("esm_infra", "esm_apps"):
        value = obj.get(key)
        clean[key] = value if value in SERVICE_STATES else "unknown"
    basis = obj.get("basis")
    clean["basis"] = basis if basis in BASES else "none"
    collected = _date(obj.get("collected_at"))  # added by the collecting side
    if collected:
        clean["collected_at"] = collected
    return clean


if __name__ == "__main__":
    # The optional root argument exists for tests; real collection never passes it.
    try:
        print(json.dumps(probe(sys.argv[1] if len(sys.argv) > 1 else "/")))
    except BaseException:
        pass  # never echo file contents through error messages
