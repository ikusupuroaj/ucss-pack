#!/usr/bin/env python3
"""離線模式測試（規格 A1～A8）：假掃描工具＋本機假伺服器，不下載任何東西、不連外網。"""
from __future__ import annotations

import base64
import glob
import hashlib
import http.server
import io
import json
import os
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
import zipfile

PACK_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PACK_DIR not in sys.path:
    sys.path.insert(0, PACK_DIR)

import osv_db  # noqa: E402
import report_gen  # noqa: E402

PACK_FILES = ("scanpack.sh", "report_gen.py", "ubuntu_status.py", "collector.py", "offline_guard.py", "osv_db.py", "pro_probe.py")

FAKE_TOOL = r'''#!/usr/bin/env python3
import json, os, signal, sys, time, urllib.request, zipfile
tool, args = os.path.basename(sys.argv[0]), sys.argv[1:]
if args[:1] == ["--version"]:
    print("Version: 0.0.0")
    sys.exit(0)
keys = ("_PROXY", "_proxy", "SYFT_", "GRYPE_")
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write(json.dumps({"tool": tool, "args": args,
                        "env": {k: v for k, v in os.environ.items() if any(x in k for x in keys)}}) + "\n")
mode = os.environ.get("FAKE_MODE", "")
if tool == "osv-scanner":  # 記下實際看到的資料庫
    root = os.environ["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"]
    seen = {"root": root, "dbs": {}}
    base = os.path.join(root, "osv-scalibr")
    for eco in sorted(os.listdir(base)) if os.path.isdir(base) else []:
        path = os.path.join(base, eco, "all.zip")
        info = seen["dbs"][eco] = {"link": os.path.islink(path), "records": None}
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as z:
                info["records"] = {n: z.read(n).decode("utf-8", "replace") for n in z.namelist()}
    json.dump(seen, open(os.environ["FAKE_LOG"] + ".db", "w"))
    if mode == "osv-killed":
        os.kill(os.getpid(), signal.SIGKILL)
    if mode == "osv-sleep":
        open(os.environ["FAKE_LOG"] + ".sleeping", "w").close()
        time.sleep(3)
    if mode == "osv-fail":
        sys.exit(127)
if tool == "trivy":
    if mode == "killed":
        os.kill(os.getpid(), signal.SIGKILL)
    if mode == "connect":
        try:
            urllib.request.urlopen("https://example.invalid:443/secret-path?token=abc", timeout=10)
            open(os.environ["FAKE_LOG"] + ".connected", "w").close()
        except Exception as exc:
            open(os.environ["FAKE_LOG"] + ".refused", "w").write(str(exc))
    if mode == "fail":
        sys.exit(3)
    if mode == "sleep":
        open(os.environ["FAKE_LOG"] + ".sleeping", "w").close()
        time.sleep(3)
    out, doc = args[args.index("--output") + 1], {"SchemaVersion": 2, "ArtifactName": "x", "Results": []}
elif tool == "syft":
    out = args[args.index("-o") + 1].split("=", 1)[1]
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
        {"type": "library", "name": "bash", "version": "1", "purl": "pkg:deb/ubuntu/bash@1"},
        {"type": "library", "name": "six", "version": "1", "purl": "pkg:pypi/six@1"}]}
elif tool == "grype":
    out, doc = args[args.index("--file") + 1], {"matches": [], "descriptor": {}}
else:
    out, doc = args[args.index("--output-file") + 1], {"results": []}
    if mode == "osv-nodb":
        sys.stderr.write("could not load db: no offline version of the OSV database is available\n")
    if mode == "osv-fetch":
        print("unable to fetch OSV database")
json.dump(doc, open(out, "w"))
'''


def guard_pids(marker: str) -> list:
    """命令列含 marker（本次測試暫存目錄）的攔截程序。"""
    out = subprocess.run(["ps", "-A", "-ww", "-o", "pid=,command="], capture_output=True, text=True).stdout
    return [int(ln.split()[0]) for ln in out.splitlines() if "offline_guard.py" in ln and marker in ln]


def _empty_db() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w"):
        pass
    return buf.getvalue()


EMPTY_DB = _empty_db()


class PackCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="ucss-offline-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.pack = os.path.join(self.tmp, "pack")
        os.makedirs(os.path.join(self.pack, "bin"))
        for name in PACK_FILES:
            shutil.copy(os.path.join(PACK_DIR, name), self.pack)
        shutil.copytree(os.path.join(PACK_DIR, "data"), os.path.join(self.pack, "data"))
        for tool in ("trivy", "syft", "grype", "osv-scanner"):
            path = os.path.join(self.pack, "bin", tool)
            with open(path, "w") as f:
                f.write(FAKE_TOOL)
            os.chmod(path, 0o755)
        host = os.path.join(self.tmp, "batch", "host1")
        os.makedirs(os.path.join(host, "etc"))
        with open(os.path.join(host, "etc", "os-release"), "w") as f:
            f.write('ID=ubuntu\nVERSION_ID="24.04"\n')
        self.batch = os.path.join(self.tmp, "batch")
        self.log = os.path.join(self.tmp, "calls.jsonl")
        self.env = {k: v for k, v in os.environ.items()
                    if not k.startswith(("SCANPACK_", "UCSS_", "SYFT_", "GRYPE_", "TRIVY_", "OSV_"))
                    and not k.lower().endswith("_proxy")}
        self.env.update(FAKE_LOG=self.log, PYTHONDONTWRITEBYTECODE="1", NO_PROXY="127.0.0.1,localhost")

    def add_dbs(self, *ecosystems: str) -> None:
        for eco in ecosystems:
            path = osv_db.db_path(os.path.join(self.pack, "cache", "osv"), eco)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as f:
                f.write(EMPTY_DB)

    def run_sh(self, *args: str, **env: str) -> subprocess.CompletedProcess:
        return subprocess.run(["bash", os.path.join(self.pack, "scanpack.sh"), *args],
                              env={**self.env, **env}, capture_output=True, text=True, timeout=90,
                              stdin=subprocess.DEVNULL)

    def scan(self, *extra: str, **env: str) -> subprocess.CompletedProcess:
        return self.run_sh("auto", "scan", "collected", self.batch, "trivy,grype,osv", *extra, **env)

    def calls(self) -> dict:
        if not os.path.exists(self.log):
            return {}
        with open(self.log) as f:
            return {c["tool"]: c for c in map(json.loads, f)}

    def report_dir(self) -> str:
        root = os.path.join(self.pack, "reports")
        dirs = sorted(d for d in os.listdir(root) if os.path.isdir(os.path.join(root, d)))
        return os.path.join(root, dirs[-1])

    def load(self, *parts: str):
        with open(os.path.join(self.report_dir(), *parts), encoding="utf-8") as f:
            return json.load(f) if parts[-1].endswith(".json") else f.read()

    def assert_no_guard(self) -> None:
        self.assertEqual(guard_pids(self.tmp), [])


class TestA1Settings(PackCase):
    def check_offline(self) -> None:
        c = self.calls()
        for flag in ("--offline-scan", "--skip-db-update", "--skip-java-db-update",
                     "--skip-version-check", "--disable-telemetry"):
            self.assertIn(flag, c["trivy"]["args"])
        self.assertIn("--offline", c["osv-scanner"]["args"])
        for tool in ("trivy", "syft", "grype", "osv-scanner"):
            env = c[tool]["env"]
            for key in ("SYFT_CHECK_FOR_APP_UPDATE", "GRYPE_CHECK_FOR_APP_UPDATE", "GRYPE_DB_AUTO_UPDATE",
                        "GRYPE_EXTERNAL_SOURCES_ENABLE", "GRYPE_DB_VALIDATE_AGE"):
                self.assertEqual(env[key], "false", key)
            proxy = env["HTTP_PROXY"]
            self.assertTrue(proxy.startswith("http://127.0.0.1:"), proxy)
            for key in ("HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
                self.assertEqual(env[key], proxy, key)
            self.assertEqual((env["NO_PROXY"], env["no_proxy"]), ("", ""))

    def test_all_three_entries(self) -> None:
        import web_console
        web_env = web_console.ConsoleContext.build_subprocess_env
        self.add_dbs("Ubuntu", "PyPI")
        ctx = web_console.ConsoleContext(root_dir=__import__("pathlib").Path(self.pack), bind="127.0.0.1",
                                         port=0, token=None)
        for extra, env in ((("--offline",), {}), ((), {"UCSS_OFFLINE": " Yes "}),
                           ((), {"UCSS_OFFLINE": web_env(ctx, offline=True)["UCSS_OFFLINE"]})):
            with self.subTest(extra=extra, env=env):
                if os.path.exists(self.log):
                    os.unlink(self.log)
                proc = self.scan(*extra, **env)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.check_offline()
                self.assert_no_guard()
                time.sleep(1)  # 報告目錄以秒命名

    def test_image_target_is_offline_too(self) -> None:
        self.add_dbs("Ubuntu", "PyPI")
        tar = shutil.make_archive(os.path.join(self.tmp, "img"), "tar", self.batch)
        proc = self.run_sh("auto", "scan", "image", tar, "trivy,grype,osv", "--offline")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.check_offline()

    def test_every_target_uses_the_shared_engine_paths(self) -> None:
        # local 模式需要 Linux 套件資料庫，這裡直接檢查程式：不可有繞過共用設定的呼叫
        with open(os.path.join(PACK_DIR, "scanpack.sh"), encoding="utf-8") as f:
            lines = f.read().splitlines()
        trivy = [ln for ln in lines if '"${BIN_DIR}/trivy" fs' in ln or '"${BIN_DIR}/trivy" image --input' in ln]
        self.assertEqual(len(trivy), 3)
        self.assertTrue(all('"${TRIVY_FLAGS[@]}"' in ln for ln in trivy), trivy)
        osv = [lines[i - 1].strip() for i, ln in enumerate(lines) if '"${BIN_DIR}/osv-scanner" scan' in ln]
        self.assertEqual(osv, ['run_osv_engine "$name" "$raw_dir" \\'] * 3)

    def test_unknown_value_stops_instead_of_going_online(self) -> None:
        for val in ("on", "y", "enabled", "2"):
            with self.subTest(val=val):
                proc = self.scan(UCSS_OFFLINE=val)
                self.assertEqual(proc.returncode, 2)
                self.assertIn("UCSS_OFFLINE", proc.stderr)
        self.assertEqual(self.calls(), {})
        for val in ("0", "false", " NO ", "off"):
            self.assertEqual(self.run_sh("--version", UCSS_OFFLINE=val).returncode, 0, val)

    def test_text_menu_offline_choice_and_update_refusal(self) -> None:
        self.add_dbs("Ubuntu", "PyPI")
        def menu(keys, **env):
            return subprocess.run(["bash", os.path.join(self.pack, "scanpack.sh")], input=keys, text=True,
                                  env={**self.env, "SKIP_WELCOME": "1", **env}, capture_output=True, timeout=90)
        out = menu(f"3\n1\n{self.batch}\n\n2\n0\n")
        self.assertIn("REPORT_DIR=", out.stdout, out.stderr)
        self.check_offline()
        out = menu("1\n0\n", UCSS_OFFLINE="1")
        self.assertIn("不執行需要連網的安裝", out.stdout)
        self.assertIn("連網模式：離線", out.stdout)

    def test_web_api_passes_offline(self) -> None:
        with open(os.path.join(PACK_DIR, "web_console.py"), encoding="utf-8") as f:
            src = f.read()
        self.assertEqual(src.count('.append("--offline")'), 2)  # 啟動掃描、採集後掃描

    def test_online_unchanged(self) -> None:
        proc = self.scan()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        c = self.calls()
        self.assertNotIn("--offline", c["osv-scanner"]["args"])
        self.assertNotIn("--skip-java-db-update", c["trivy"]["args"])
        for call in c.values():
            self.assertNotIn("HTTP_PROXY", call["env"])
            self.assertNotIn("SYFT_CHECK_FOR_APP_UPDATE", call["env"])
            self.assertNotIn("GRYPE_DB_VALIDATE_AGE", call["env"])
        self.assertFalse(os.path.exists(os.path.join(self.report_dir(), "raw", "offline_guard.json")))
        self.assertIn('"offline_notice": []', self.load("report.html"))


class TestA2Guard(PackCase):
    def test_blocked_connection_is_logged_and_shown(self) -> None:
        proc = self.scan("--offline", FAKE_MODE="connect")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(os.path.exists(self.log + ".refused"))
        with open(self.log + ".refused") as f:
            self.assertIn("403", f.read())
        self.assertFalse(os.path.exists(self.log + ".connected"))
        doc = self.load("raw", "offline_guard.json")
        self.assertTrue(doc["active"])
        self.assertEqual(doc["blocked_total"], 1)
        self.assertEqual([(b["host"], b["port"], b["count"]) for b in doc["blocked"]], [("example.invalid", 443, 1)])
        self.assertNotIn("secret-path", json.dumps(doc))
        html = self.load("report.html")
        self.assertIn("離線模式：已攔截 1 次對外連線（example.invalid:443（1 次））", html)
        self.assertIn('id="offlineBanner"', html)

    def test_notice_text_and_db_dates(self) -> None:
        cache = os.path.join(self.tmp, "c")
        os.makedirs(os.path.join(cache, "trivy", "db"))
        with open(os.path.join(cache, "trivy", "db", "metadata.json"), "w") as f:
            json.dump({"UpdatedAt": "2026-12-01T00:00:00Z"}, f)
        old = {k: os.environ.get(k) for k in ("TRIVY_CACHE_DIR", "GRYPE_DB_CACHE_DIR")}
        os.environ.update(TRIVY_CACHE_DIR=os.path.join(cache, "trivy"), GRYPE_DB_CACHE_DIR=os.path.join(cache, "grype"))
        try:
            lines = report_gen.build_offline_notice("offline", {"active": True, "blocked_total": 0}, "2026-12-24")
            legacy = report_gen.build_offline_notice("offline", None, "2026-12-24")
        finally:
            for k, v in old.items():
                os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)
        self.assertEqual(lines[0], "離線模式：未偵測到經由代理的 HTTP／HTTPS 對外連線")
        self.assertIn("2026-12-01（已超過 7 天", lines[1])
        self.assertEqual(lines[2], "Grype 資料庫日期：未確認")
        self.assertEqual(legacy[0], "離線標記（舊版未強制）")
        self.assertEqual(report_gen.build_offline_notice("online", None), [])
        # 優先採用 Grype 結果檔裡的建置日，而不是資料庫檔案時間；多台主機取最舊
        for name, built in (("a", "2026-12-20"), ("b", "2026-12-01")):
            with open(os.path.join(self.tmp, f"{name}-grype.json"), "w") as f:
                json.dump({"matches": [], "descriptor": {"db": {"status": {"built": built + "T06:22:58Z"}}}}, f)
        lines = report_gen.build_offline_notice("offline", {"active": True}, "2026-12-24", self.tmp)
        self.assertTrue(any(ln.startswith("Grype 資料庫日期：2026-12-01（已超過 7 天") for ln in lines), lines)


class TestA3A4Osv(PackCase):
    def test_missing_db_skips_then_runs_when_complete(self) -> None:
        self.add_dbs("Ubuntu")
        proc = self.scan("--offline")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("osv-scanner", self.calls())
        rec = self.load("raw", "host1-engines.json")["osv"]
        self.assertEqual((rec["status"], rec["reason"]), ("skipped", "offline_db_missing:PyPI"))
        card = self.load("report.html")
        self.assertRegex(card, r'"label": "掃描不完整[^"]*缺少 OSV 離線資料庫：PyPI')
        self.assertIn("缺少 OSV 離線資料庫：PyPI", card)
        self.assertIn('"level": "incomplete"', card)

        self.add_dbs("PyPI")
        time.sleep(1)
        proc = self.scan("--offline")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("--offline", self.calls()["osv-scanner"]["args"])
        self.assertEqual(self.load("raw", "host1-engines.json")["osv"]["status"], "ok")

    def test_tar_without_sbom_is_unknown(self) -> None:
        tar = os.path.join(self.tmp, "img.tar")
        shutil.make_archive(tar[:-4], "tar", self.batch)
        proc = self.run_sh("auto", "scan", "tar", tar, "osv,trivy", "--offline", SCANPACK_BIN_DIR=self.no_syft())
        self.assertEqual(proc.returncode, 0, proc.stderr)
        rec = self.load("raw", "img-engines.json")["osv"]
        self.assertEqual((rec["status"], rec["reason"]), ("skipped", "offline_db_unknown"))
        self.assertNotIn("osv-scanner", self.calls())

    def no_syft(self) -> str:
        os.unlink(os.path.join(self.pack, "bin", "syft"))
        return os.path.join(self.pack, "bin")

    def test_db_error_message_marks_failed(self) -> None:
        self.add_dbs("Ubuntu", "PyPI")
        for mode in ("osv-nodb", "osv-fetch"):
            with self.subTest(mode=mode):
                proc = self.scan("--offline", FAKE_MODE=mode)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                rec = self.load("raw", "host1-engines.json")["osv"]
                self.assertEqual((rec["status"], rec["exit_code"], rec["reason"]), ("failed", 0, "offline_db_error"))
                time.sleep(1)

    def test_purl_mapping(self) -> None:
        purls = ["pkg:deb/debian/a@1", "pkg:rpm/rocky/a@1", "pkg:rpm/redhat/a@1", "pkg:rpm/almalinux/a@1",
                 "pkg:apk/alpine/a@1", "pkg:npm/%40scope/a@1", "pkg:golang/x/y@1", "pkg:maven/g/a@1",
                 "pkg:cargo/a@1", "pkg:gem/a@1", "pkg:composer/v/a@1", "pkg:nuget/a@1", "pkg:generic/a@1"]
        got = osv_db.required_ecosystems({"components": [{"purl": p} for p in purls]})
        self.assertEqual(got, ["Debian", "Rocky Linux", "Red Hat", "AlmaLinux", "Alpine", "npm", "Go",
                               "Maven", "crates.io", "RubyGems", "Packagist", "NuGet"])


class TestA5GuardStartFailure(PackCase):
    def test_no_engine_runs(self) -> None:
        with open(os.path.join(self.pack, "offline_guard.py"), "w") as f:
            f.write("raise SystemExit('boom')\n")
        proc = self.scan("--offline")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("離線攔截程式無法啟動", proc.stderr)
        self.assertEqual(self.calls(), {})
        self.assertEqual([d for d in os.listdir(os.path.join(self.pack, "reports")) if d.startswith("2")], [])


class TestGuardProcess(PackCase):
    def start(self, wrapper: bool):
        log, port = os.path.join(self.tmp, "g.json"), os.path.join(self.tmp, "g.port")
        cmd = [sys.executable, "-B", os.path.join(self.pack, "offline_guard.py"), log, port]
        if wrapper:  # 由一個會被砍掉的父程序啟動
            cmd = [sys.executable, "-c", "import subprocess,sys; subprocess.Popen(sys.argv[1:]).wait()", *cmd]
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            if os.path.exists(port):
                break
            time.sleep(0.05)
        return proc, log

    def test_exits_when_parent_is_killed_and_log_is_not_clean(self) -> None:
        proc, log = self.start(True)
        proc.kill()
        proc.wait()
        for _ in range(60):
            if not guard_pids(self.tmp):
                break
            time.sleep(0.1)
        self.assert_no_guard()
        with open(log) as f:
            doc = json.load(f)
        self.assertFalse(doc["active"])
        lines = report_gen.build_offline_notice("offline", doc, "2026-12-24")
        self.assertIn("紀錄可能不完整", lines[0])

    def test_listens_on_loopback_only(self) -> None:
        with open(os.path.join(PACK_DIR, "offline_guard.py"), encoding="utf-8") as f:
            self.assertIn('Server(("127.0.0.1", 0), Handler)', f.read())


class TestSlimKeepsUnimportantFlag(unittest.TestCase):
    def test_flag_on_another_package_is_kept_as_a_stub(self) -> None:
        for extra in ({"urgency": "unimportant"}, {"ubuntu_priority": "negligible"}, {"urgency": "low"}):
            raw = json.dumps({"id": "X", "affected": [
                {"package": {"name": "mine", "ecosystem": "Debian:12"}, "versions": ["1"]},
                {"package": {"name": "other", "ecosystem": "Debian:12"}, "versions": ["1"] * 9,
                 "ecosystem_specific": {**extra, "binaries": [1]}}]}).encode()
            got = json.loads(osv_db.slim_record(raw, {"mine"}))["affected"]
            want = [] if extra.get("urgency") == "low" else [
                {"package": {"name": "other", "ecosystem": "Debian:12"}, "ecosystem_specific": extra}]
            self.assertEqual(got[1:], want)
            self.assertEqual(got[0]["versions"], ["1"])
            self.assertIsNone(osv_db.slim_record(raw, {"none"}))


class TestA6NoLeftovers(PackCase):
    def test_success_and_engine_failure(self) -> None:
        for mode in ("", "fail"):
            with self.subTest(mode=mode):
                proc = self.scan("--offline", FAKE_MODE=mode)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assert_no_guard()
                time.sleep(1)

    def test_term(self) -> None:
        for whole_group in (True, False):
            with self.subTest(whole_group=whole_group):
                marker = self.log + ".sleeping"
                if os.path.exists(marker):
                    os.unlink(marker)
                proc = subprocess.Popen(
                    ["bash", os.path.join(self.pack, "scanpack.sh"), "auto", "scan", "collected",
                     self.batch, "trivy", "--offline"],
                    env={**self.env, "FAKE_MODE": "sleep"}, start_new_session=True,
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                for _ in range(200):
                    if os.path.exists(marker):
                        break
                    time.sleep(0.05)
                self.assertTrue(os.path.exists(marker))
                self.assertEqual(len(guard_pids(self.tmp)), 1)
                if whole_group:
                    os.killpg(proc.pid, signal.SIGTERM)
                else:
                    proc.terminate()
                self.assertEqual(proc.wait(timeout=20), 143)
                for _ in range(40):
                    if not guard_pids(self.tmp):
                        break
                    time.sleep(0.05)
                self.assert_no_guard()
                time.sleep(1)


class FakeBucket(http.server.BaseHTTPRequestHandler):
    mode: dict = {}
    seen: list = []
    body = b""

    def log_message(self, *args) -> None:
        pass

    def do_GET(self) -> None:
        self.seen.append(self.path)
        how = self.mode.get(self.path, "ok")
        data = b"not a zip" if how == "notzip" else self.body
        md5 = base64.b64encode(hashlib.md5(b"other" if how == "badmd5" else data).digest()).decode()
        self.send_response(500 if how == "error" else 200)
        self.send_header("x-goog-hash", "crc32c=AAAAAA==")
        self.send_header("x-goog-hash", "md5=" + md5)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data[:len(data) // 2] if how == "cut" else data)


class TestA7Download(PackCase):
    def setUp(self) -> None:
        super().setUp()
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("a.json", "{}")
        FakeBucket.body, FakeBucket.mode, FakeBucket.seen = buf.getvalue(), {}, []
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeBucket)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.env["UCSS_OSV_DB_BASE_URL"] = f"http://127.0.0.1:{srv.server_address[1]}"
        self.cache = os.path.join(self.pack, "cache", "osv")

    def read(self, eco: str) -> bytes:
        with open(osv_db.db_path(self.cache, eco), "rb") as f:
            return f.read()

    def test_success(self) -> None:
        proc = self.run_sh("auto", "update", "osv-db")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(len(FakeBucket.seen), len(osv_db.ECOSYSTEMS))
        self.assertIn("/Rocky%20Linux/all.zip", FakeBucket.seen)
        self.assertEqual(self.read("Ubuntu"), FakeBucket.body)
        self.assertNotIn("Trivy", proc.stdout)
        status = json.loads(self.run_sh("auto", "status").stdout)["osv_offline_db"]
        self.assertTrue(status["Red Hat"]["present"])
        self.assertRegex(status["Red Hat"]["updated_date"], r"^\d{4}-\d{2}-\d{2}$")

    def test_failures_keep_old_files(self) -> None:
        self.add_dbs(*osv_db.ECOSYSTEMS)
        FakeBucket.mode = {"/Ubuntu/all.zip": "badmd5", "/Debian/all.zip": "notzip",
                           "/PyPI/all.zip": "cut", "/npm/all.zip": "error"}
        proc = self.run_sh("auto", "update", "osv-db")
        self.assertNotEqual(proc.returncode, 0)
        for eco in ("Ubuntu", "Debian", "PyPI", "npm"):
            self.assertEqual(self.read(eco), EMPTY_DB, eco)
            self.assertEqual(os.listdir(os.path.dirname(osv_db.db_path(self.cache, eco))), ["all.zip"])
        self.assertEqual(self.read("Go"), FakeBucket.body)  # 其他照常更新

    def test_not_in_default_update_tokens(self) -> None:
        with open(os.path.join(PACK_DIR, "scanpack.sh"), encoding="utf-8") as f:
            self.assertIn("upd_tokens=(trivy grype osv)\n", f.read())

    def test_selective_download_and_invalid_ecosystem(self) -> None:
        proc = self.run_sh("auto", "update", "osv-db", "Ubuntu,pypi")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(FakeBucket.seen, ["/Ubuntu/all.zip", "/PyPI/all.zip"])
        self.assertEqual(self.read("Ubuntu"), FakeBucket.body)
        self.assertEqual(self.read("PyPI"), FakeBucket.body)
        self.assertFalse(os.path.exists(osv_db.db_path(self.cache, "Debian")))

        FakeBucket.seen = []
        proc2 = self.run_sh("auto", "update", "osv-db", "Go", "ROCKY LINUX")
        self.assertEqual(proc2.returncode, 0, proc2.stdout + proc2.stderr)
        self.assertEqual(FakeBucket.seen, ["/Go/all.zip", "/Rocky%20Linux/all.zip"])
        self.assertEqual(self.read("Go"), FakeBucket.body)
        self.assertEqual(self.read("Rocky Linux"), FakeBucket.body)

        FakeBucket.seen = []
        bad = self.run_sh("auto", "update", "osv-db", "NotAnEco")
        self.assertNotEqual(bad.returncode, 0)
        self.assertEqual(FakeBucket.seen, [])
        self.assertIn("NotAnEco", bad.stderr)
        self.assertIn("Ubuntu", bad.stderr)
        self.assertIn("PyPI", bad.stderr)

        empty_tok = subprocess.run(
            [sys.executable, os.path.join(self.pack, "osv_db.py"), "download", "Ubuntu,"],
            env={**self.env, "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": self.cache},
            capture_output=True, text=True,
        )
        self.assertNotEqual(empty_tok.returncode, 0)
        self.assertIn("Ubuntu", empty_tok.stderr)


class TestA8Refuse(PackCase):
    def test_update_and_self_update_refused(self) -> None:
        for args in (("auto", "update"), ("auto", "update", "trivy"), ("auto", "update", "osv-db"),
                     ("auto", "self-update"), ("auto", "self-update", "--check")):
            with self.subTest(args=args):
                proc = self.run_sh(*args, UCSS_OFFLINE="1")
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("離線模式", proc.stdout + proc.stderr)
                self.assertNotIn("[下載]", proc.stdout)
                self.assertNotIn("[安裝]", proc.stdout)


def advisory(*names: str) -> str:
    return json.dumps({"id": "X", "summary": "保留", "affected": [
        {"package": {"ecosystem": "Ubuntu:24.04:LTS", "name": n}, "versions": ["1"]} for n in names]})


class TestSlimNames(unittest.TestCase):
    def test_every_source_of_names(self) -> None:
        sbom = {"components": [
            {"name": "comp-name", "purl": "pkg:deb/ubuntu/libstdc%2B%2B6@1?arch=amd64&upstream=gcc-12%4012.3",
             "properties": [{"name": "syft:metadata:source", "value": "meta-src"},
                            {"name": "syft:location:0:path", "value": "/not/a/name"}],
             "components": [{"name": "nested", "purl": "pkg:rpm/rocky/sub@1?upstream=two%2Cthree%401"}]},
            {"purl": "pkg:rpm/rocky/bash-doc@5?upstream=bash-sh-5.1.8-6.el9.src.rpm"}]}
        names = osv_db.package_names(sbom)
        for want in ("comp-name", "libstdc++6", "gcc-12", "meta-src", "nested", "sub", "two", "three",
                     "bash-doc", "bash-sh"):
            self.assertIn(want, names)
        self.assertNotIn("/not/a/name", names)


class TestSlim(PackCase):
    BROKEN = '{"id": "B", "affected": [{"package": {"name": "bash"'
    ODD = '{"id": "O", "affected": {"package": {"name": "bash"}}}'
    ESCAPED = '{"id": "E", "affected": [{"package": {"name": "ba\\u0073h"}}]}'

    def write_db(self, eco: str, records: dict) -> str:
        path = osv_db.db_path(os.path.join(self.pack, "cache", "osv"), eco)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with zipfile.ZipFile(path, "w") as z:
            for name, body in records.items():
                z.writestr(name, body)
        return path

    def setup_dbs(self) -> None:
        self.write_db("Ubuntu", {
            "kernel.json": advisory("linux", "linux-aws", "bash", "linux-azure", "bash"),
            "other.json": advisory("firefox"), "broken.json": self.BROKEN,
            "odd.json": self.ODD, "escaped.json": self.ESCAPED})
        self.write_db("PyPI", {"p.json": "{}"})
        self.write_db("Debian", {"d.json": advisory("bash")})

    def seen(self) -> dict:
        with open(self.log + ".db") as f:
            return json.load(f)

    def assert_no_temp(self) -> None:
        self.assertEqual(glob.glob(os.path.join(self.pack, "cache", "osv-slim.*")), [])

    def test_scanner_sees_slim_db_and_temp_is_removed(self) -> None:
        self.setup_dbs()
        original = osv_db.db_path(os.path.join(self.pack, "cache", "osv"), "Ubuntu")
        with open(original, "rb") as f:
            before = f.read()
        proc = self.scan("--offline")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        seen = self.seen()
        self.assertTrue(seen["root"].startswith(os.path.join(self.pack, "cache", "osv-slim.")), seen["root"])
        ubuntu = seen["dbs"]["Ubuntu"]
        self.assertFalse(ubuntu["link"])
        records = ubuntu["records"]
        self.assertEqual(sorted(records), ["broken.json", "escaped.json", "kernel.json", "odd.json"])
        self.assertEqual((records["broken.json"], records["odd.json"]), (self.BROKEN, self.ODD))
        doc = json.loads(records["kernel.json"])
        self.assertEqual([a["package"]["name"] for a in doc["affected"]], ["bash", "bash"])
        self.assertEqual((doc["id"], doc["summary"]), ("X", "保留"))
        self.assertEqual(json.loads(records["escaped.json"])["affected"][0]["package"]["name"], "bash")
        self.assertTrue(seen["dbs"]["PyPI"]["link"])
        self.assertTrue(seen["dbs"]["Debian"]["link"])  # SBOM 不需要的不精簡
        with open(original, "rb") as f:
            self.assertEqual(f.read(), before)
        self.assert_no_temp()
        self.assertNotIn("[WARN]", proc.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.report_dir(), "raw", "host1-osv-slim.err.log")))

    def test_image_target_uses_slim_db(self) -> None:
        self.setup_dbs()
        tar = shutil.make_archive(os.path.join(self.tmp, "img"), "tar", self.batch)
        proc = self.run_sh("auto", "scan", "image", tar, "trivy,grype,osv", "--offline")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse(self.seen()["dbs"]["Ubuntu"]["link"])
        self.assert_no_temp()

    def test_damaged_db_is_failed_not_ok(self) -> None:
        self.setup_dbs()
        path = osv_db.db_path(os.path.join(self.pack, "cache", "osv"), "Ubuntu")
        with zipfile.ZipFile(path) as z:
            info = z.infolist()[0]
        with open(path, "r+b") as f:  # 改壞第一筆的內容，讓 CRC 不符
            f.seek(info.header_offset + 30 + len(info.filename.encode()) + 2)
            f.write(b"\xff\xff\xff")
        proc = self.scan("--offline")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("osv-scanner", self.calls())
        rec = self.load("raw", "host1-engines.json")["osv"]
        self.assertEqual((rec["status"], rec["reason"]), ("failed", "offline_db_error"))
        self.assertIn("OSV 離線資料庫損壞", proc.stderr)
        self.assertIn("OSV 離線資料庫缺漏或無法讀取", self.load("report.html"))
        self.assert_no_temp()

    def test_non_os_damaged_db_is_failed_and_incomplete(self) -> None:
        self.setup_dbs()
        pypi_path = osv_db.db_path(os.path.join(self.pack, "cache", "osv"), "PyPI")
        with zipfile.ZipFile(pypi_path) as z:
            info = z.infolist()[0]
        with open(pypi_path, "r+b") as f:  # 改壞 PyPI 非 OS 資料庫的 CRC
            f.seek(info.header_offset + 30 + len(info.filename.encode()) + 2)
            f.write(b"\xff\xff\xff")
        proc = self.scan("--offline")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("osv-scanner", self.calls())
        rec = self.load("raw", "host1-engines.json")["osv"]
        self.assertEqual((rec["status"], rec["reason"]), ("failed", "offline_db_error"))
        html = self.load("report.html")
        self.assertIn("OSV 離線資料庫缺漏或無法讀取", html)
        self.assertIn('"level": "incomplete"', html)
        self.assertRegex(html, r'"label": "掃描不完整')
        self.assert_no_temp()

    def test_slim_struct_error_returns_exit_3(self) -> None:
        self.setup_dbs()
        sbom_path = os.path.join(self.tmp, "sbom.cdx.json")
        with open(sbom_path, "w", encoding="utf-8") as f:
            json.dump({"components": [{"name": "six", "purl": "pkg:pypi/six@1"}]}, f)
        outdir = os.path.join(self.tmp, "slim-out")
        old_cache = os.environ.get("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY")
        os.environ["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"] = os.path.join(self.pack, "cache", "osv")
        try:
            with unittest.mock.patch("zipfile.ZipFile", side_effect=struct.error("unpack requires a buffer")):
                rc = osv_db.main(["slim", sbom_path, outdir])
            self.assertEqual(rc, 3)
        finally:
            if old_cache is None:
                os.environ.pop("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY", None)
            else:
                os.environ["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"] = old_cache

    def test_other_slim_error_falls_back_to_full_db(self) -> None:
        self.setup_dbs()
        src = os.path.join(self.pack, "osv_db.py")
        with open(src, encoding="utf-8") as f:
            code = f.read()
        with open(src, "w", encoding="utf-8") as f:
            f.write(code.replace("    need = required_ecosystems(sbom)\n    names", "    raise OSError(28, 'disk full')\n    names"))
        proc = self.scan("--offline")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(self.seen()["root"], os.path.join(self.pack, "cache", "osv"))
        self.assertIn("[WARN] host1/osv 無法精簡離線資料庫，改用完整資料庫", proc.stderr)
        self.assertEqual(self.load("raw", "host1-engines.json")["osv"]["status"], "ok")
        self.assert_no_temp()

    def test_each_host_is_cleaned_before_the_next(self) -> None:
        self.setup_dbs()
        shutil.copytree(os.path.join(self.batch, "host1"), os.path.join(self.batch, "host2"))
        src = os.path.join(self.pack, "bin", "osv-scanner")
        os.rename(src, src + ".real")
        with open(src, "w") as f:
            f.write('#!/bin/sh\n[ "$1" = scan ] && ls -d "%s"/cache/osv-slim.* | wc -l >> "%s"\nexec "$0.real" "$@"\n' % (self.pack, self.log + ".n"))
        os.chmod(src, 0o755)
        self.assertEqual(self.scan("--offline").returncode, 0)
        with open(self.log + ".n") as f:
            self.assertEqual(f.read().split(), ["1", "1"])

    def test_gauge_mode_signals_remove_temp(self) -> None:
        self.setup_dbs()
        for sig in (signal.SIGTERM, signal.SIGHUP):
            with self.subTest(sig=sig):
                marker = self.log + ".sleeping"
                if os.path.exists(marker):
                    os.unlink(marker)
                proc = subprocess.Popen(
                    ["bash", "-c", 'source "$1/scanpack.sh"; ( run_scan_job collected "$2" osv true "$3" ) | cat',
                     "bash", self.pack, self.batch, self.log + ".sum"],
                    env={**self.env, "FAKE_MODE": "osv-sleep", "SCANPACK_LIB_ONLY": "1", "UCSS_OFFLINE": "1"},
                    start_new_session=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL)
                for _ in range(200):
                    if os.path.exists(marker):
                        break
                    time.sleep(0.05)
                self.assertTrue(os.path.exists(marker))
                os.killpg(proc.pid, sig)
                proc.wait(timeout=20)
                for _ in range(60):
                    if not glob.glob(os.path.join(self.pack, "cache", "osv-slim.*")):
                        break
                    time.sleep(0.05)
                self.assert_no_temp()
                self.assert_no_guard()
                time.sleep(1)

    def test_gauge_mode_isolated_tmpdir_and_preserves_parent_sumf(self) -> None:
        self.setup_dbs()
        parent_sumf = os.path.join(self.tmp, "parent_sumf.txt")
        with open(parent_sumf, "w", encoding="utf-8") as f:
            f.write("")
        # 1) Normal gauge run must preserve parent's sumf in _TEMP_PATHS and clean subshell SCAN_WARN_LOG in TMPDIR
        iso_tmp = os.path.join(self.tmp, "iso_tmp_ok")
        os.makedirs(iso_tmp, exist_ok=True)
        ok_proc = subprocess.run(
            [
                "bash", "-c",
                'source "$1/scanpack.sh"; _TEMP_PATHS+=("$3"); '
                '( run_scan_job collected "$2" trivy true "$3" ) | cat >/dev/null; '
                'test -f "$3" || exit 99',
                "bash", self.pack, self.batch, parent_sumf,
            ],
            env={**self.env, "SCANPACK_LIB_ONLY": "1", "TMPDIR": iso_tmp},
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stderr)
        self.assertEqual(os.listdir(iso_tmp), [])

        # 2) Interrupt signals (SIGINT, SIGTERM, SIGHUP) in online & offline gauge mode clean SCAN_WARN_LOG in TMPDIR
        for offline, fake_mode, engine in (("1", "osv-sleep", "osv"), ("0", "sleep", "trivy")):
            for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
                with self.subTest(offline=offline, sig=sig):
                    sub_tmp = os.path.join(self.tmp, f"iso_tmp_{offline}_{sig.value}")
                    os.makedirs(sub_tmp, exist_ok=True)
                    marker = self.log + ".sleeping"
                    if os.path.exists(marker):
                        os.unlink(marker)
                    proc = subprocess.Popen(
                        [
                            "bash", "-c",
                            'source "$1/scanpack.sh"; _TEMP_PATHS+=("$3"); '
                            '( run_scan_job collected "$2" "$4" true "$3" ) | cat',
                            "bash", self.pack, self.batch, parent_sumf, engine,
                        ],
                        env={
                            **self.env,
                            "FAKE_MODE": fake_mode,
                            "SCANPACK_LIB_ONLY": "1",
                            "UCSS_OFFLINE": offline,
                            "TMPDIR": sub_tmp,
                        },
                        start_new_session=True,
                        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    )
                    for _ in range(200):
                        if os.path.exists(marker):
                            break
                        time.sleep(0.05)
                    self.assertTrue(os.path.exists(marker))
                    os.killpg(proc.pid, sig)
                    proc.wait(timeout=20)
                    for _ in range(60):
                        if not os.listdir(sub_tmp) and not guard_pids(self.tmp):
                            break
                        time.sleep(0.05)
                    self.assertEqual(os.listdir(sub_tmp), [], f"leftover temp files in TMPDIR for {sig}")
                    self.assert_no_temp()
                    self.assert_no_guard()
                    time.sleep(1)

    def test_clean_cache_removes_leftovers(self) -> None:
        left = os.path.join(self.pack, "cache", "osv-slim.abc")
        os.makedirs(left)
        self.run_sh("auto", "clean", "cache")
        self.assertFalse(os.path.exists(left))

    def test_engine_failure_removes_temp(self) -> None:
        self.setup_dbs()
        proc = self.scan("--offline", FAKE_MODE="osv-fail")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("osv-slim.", self.seen()["root"])
        self.assert_no_temp()

    def test_term_removes_temp(self) -> None:
        self.setup_dbs()
        for whole_group in (True, False):
            with self.subTest(whole_group=whole_group):
                marker = self.log + ".sleeping"
                if os.path.exists(marker):
                    os.unlink(marker)
                proc = subprocess.Popen(
                    ["bash", os.path.join(self.pack, "scanpack.sh"), "auto", "scan", "collected",
                     self.batch, "osv", "--offline"],
                    env={**self.env, "FAKE_MODE": "osv-sleep"}, start_new_session=True,
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                for _ in range(200):
                    if os.path.exists(marker):
                        break
                    time.sleep(0.05)
                self.assertTrue(os.path.exists(marker))
                if whole_group:
                    os.killpg(proc.pid, signal.SIGTERM)
                else:
                    proc.terminate()
                self.assertEqual(proc.wait(timeout=20), 143)
                self.assert_no_temp()
                time.sleep(1)

    def test_online_does_not_slim(self) -> None:
        self.setup_dbs()
        proc = self.scan()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(self.seen()["root"], os.path.join(self.pack, "cache", "osv"))
        self.assertNotIn("--offline", self.calls()["osv-scanner"]["args"])
        self.assertFalse(os.path.exists(os.path.join(self.report_dir(), "raw", "host1-osv-slim.err.log")))
        self.assert_no_temp()


class TestKilled137(PackCase):
    TEXT = "被系統中斷，可能是記憶體不足"

    def test_reason_warning_and_report(self) -> None:
        self.add_dbs("Ubuntu", "PyPI")
        for mode, engine in (("osv-killed", "osv"), ("killed", "trivy")):
            with self.subTest(engine=engine):
                proc = self.scan("--offline", FAKE_MODE=mode)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                rec = self.load("raw", "host1-engines.json")[engine]
                self.assertEqual((rec["status"], rec["exit_code"], rec["reason"]), ("failed", 137, "killed_137"))
                self.assertIn("被系統強制結束，最可能是記憶體不足；可用 sudo dmesg 確認", proc.stderr)
                html = self.load("report.html")
                self.assertRegex(html, r'"label": "[^"]*' + self.TEXT)
                self.assertIn("engReasonText(engObj.reason)", html)
                time.sleep(1)

    def test_old_reports_show_the_same_text(self) -> None:
        for reason in ("exit_137", "killed_137"):
            self.assertEqual(report_gen.engine_reason_text(reason), self.TEXT)
        self.assertEqual(report_gen.engine_reason_text("exit_3"), "exit_3")


if __name__ == "__main__":
    unittest.main()
