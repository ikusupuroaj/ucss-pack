#!/usr/bin/env python3
"""Unit tests for v0.3.7 Items 6-8 (incomplete cleanup, text osv-db + Trivy Java DB, Py3.8 tar + whiptail TUI)."""
from __future__ import annotations

import json
import os
import pty
import re
import select
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from pathlib import Path

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
PACK_DIR = os.path.dirname(TESTS_DIR)
SCANPACK_SH = os.path.join(PACK_DIR, "scanpack.sh")

if PACK_DIR not in sys.path:
    sys.path.insert(0, PACK_DIR)
if TESTS_DIR not in sys.path:
    sys.path.insert(0, TESTS_DIR)

import web_console  # noqa: E402
from test_batch5 import (  # noqa: E402
    _FAKE_ENGINES,
    _raw_http_request,
    _start_test_server,
    _stop_test_server,
)


def _base_env(tmp: str) -> dict:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("SCANPACK_", "UCSS_"))}
    for sub in ("bin", "cache", "reports", "exceptions", "work", "collected", "images", "inventory"):
        env_key = "SCANPACK_REPORT_ROOT" if sub == "reports" else (
            "SCANPACK_EXC_DIR" if sub == "exceptions" else f"SCANPACK_{sub.upper()}_DIR"
        )
        env[env_key] = os.path.join(tmp, sub)
        os.makedirs(env[env_key], exist_ok=True)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def _run_pty_whiptail(
    script_path: str,
    args: list,
    env: dict,
    timeout: float = 20.0,
) -> tuple[int, str]:
    """Run scanpack.sh attached to a real PTY so `[ -t 0 ] && [ -t 1 ]` detects mock whiptail."""
    master_fd, slave_fd = pty.openpty()
    try:
        proc = subprocess.Popen(
            ["bash", script_path, *args],
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            env=env,
            start_new_session=True,
            close_fds=True,
        )
    finally:
        os.close(slave_fd)

    chunks = []
    deadline = time.monotonic() + timeout
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                proc.kill()
                raise TimeoutError(f"PTY command timed out: {args!r}")
            rlist, _, _ = select.select([master_fd], [], [], min(0.2, remaining))
            if rlist:
                try:
                    data = os.read(master_fd, 4096)
                except OSError:
                    data = b""
                if data:
                    chunks.append(data.decode("utf-8", "replace"))
                    continue
            if proc.poll() is not None:
                # Drain any trailing output
                while True:
                    r2, _, _ = select.select([master_fd], [], [], 0.05)
                    if not r2:
                        break
                    try:
                        d2 = os.read(master_fd, 4096)
                    except OSError:
                        break
                    if not d2:
                        break
                    chunks.append(d2.decode("utf-8", "replace"))
                break
        rc = proc.wait(timeout=5)
    finally:
        os.close(master_fd)
    return rc, "".join(chunks)


_MOCK_WHIPTAIL = r'''#!/usr/bin/env python3
import json, os, sys

log_path = os.environ["MOCK_WHIPTAIL_LOG"]
state_path = os.environ["MOCK_WHIPTAIL_STATE"]
script_path = os.environ["MOCK_WHIPTAIL_SCRIPT"]

args = sys.argv[1:]
# Drain stdin when --gauge is used
stdin_data = ""
if "--gauge" in args:
    stdin_data = sys.stdin.read()

title = ""
if "--title" in args:
    idx = args.index("--title")
    if idx + 1 < len(args):
        title = args[idx + 1]

mode = "other"
for flag in ("--msgbox", "--yesno", "--menu", "--checklist", "--inputbox", "--gauge"):
    if flag in args:
        mode = flag[2:]
        break

with open(log_path, "a", encoding="utf-8") as f:
    f.write(json.dumps({"mode": mode, "title": title, "args": args, "stdin": stdin_data}, ensure_ascii=False) + "\n")

with open(script_path, encoding="utf-8") as f:
    actions = json.load(f)

idx = 0
if os.path.exists(state_path):
    with open(state_path, encoding="utf-8") as f:
        idx = int(f.read().strip() or "0")

action = actions[idx] if idx < len(actions) else {"rc": 1, "out": ""}
with open(state_path, "w", encoding="utf-8") as f:
    f.write(str(idx + 1))

out = action.get("out", "")
if out:
    sys.stderr.write(out)
    sys.stderr.flush()
sys.exit(int(action.get("rc", 0)))
'''


class TestItem6InterruptedScanCleanup(unittest.TestCase):
    """Item 6: Clean interrupted scan leftovers (reports/*/raw) while preserving complete & active reports."""

    def test_auto_clean_incomplete_and_text_menu_4(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = _base_env(tmp)
            rep_root = Path(env["SCANPACK_REPORT_ROOT"])

            # 1) Complete report -> KEEP
            complete = rep_root / "20261227-100000"
            (complete / "raw").mkdir(parents=True)
            (complete / "summary.json").write_text(json.dumps({"generated_at": "2026-12-27 10:00:00 CST (+0800)", "targets": [], "kpis": {}}), encoding="utf-8")
            (complete / "report.html").write_text("<html>ok</html>", encoding="utf-8")

            # 2) Diff report -> KEEP
            diff_dir = rep_root / "diff-20261227-100001"
            diff_dir.mkdir(parents=True)
            (diff_dir / "diff.html").write_text("<html>diff</html>", encoding="utf-8")

            # 3) Interrupted scan (raw only) -> DELETE
            inc_raw = rep_root / "20261227-100002"
            (inc_raw / "raw").mkdir(parents=True)
            (inc_raw / "targets.json").write_text("[]", encoding="utf-8")

            # 4) Interrupted scan (raw + summary.json, missing report.html) -> DELETE
            inc_no_html = rep_root / "20261227-100003"
            (inc_no_html / "raw").mkdir(parents=True)
            (inc_no_html / "summary.json").write_text("{}", encoding="utf-8")

            # 5) Interrupted scan (raw + report.html, missing summary.json) -> DELETE
            inc_no_sum = rep_root / "20261227-100004"
            (inc_no_sum / "raw").mkdir(parents=True)
            (inc_no_sum / "report.html").write_text("<html>partial</html>", encoding="utf-8")

            # 6) Active in-progress scan (.scanning.pid == current live PID) -> KEEP
            active_dir = rep_root / "20261227-100005"
            (active_dir / "raw").mkdir(parents=True)
            (active_dir / ".scanning.pid").write_text(str(os.getpid()), encoding="utf-8")

            # 7) Crashed scan (.scanning.pid == dead PID) -> DELETE
            crashed_dir = rep_root / "20261227-100006"
            (crashed_dir / "raw").mkdir(parents=True)
            (crashed_dir / ".scanning.pid").write_text("99999999", encoding="utf-8")

            proc = subprocess.run(
                ["bash", SCANPACK_SH, "auto", "clean", "incomplete"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("CLEAN_OK: incomplete", proc.stdout)
            self.assertIn("deleted=4", proc.stdout)

            self.assertTrue(complete.is_dir())
            self.assertTrue(diff_dir.is_dir())
            self.assertTrue(active_dir.is_dir())
            for gone in (inc_raw, inc_no_html, inc_no_sum, crashed_dir):
                self.assertFalse(gone.exists(), f"Should have deleted {gone}")

            # Text menu_clean option 4
            inc_menu = rep_root / "20261227-100007"
            (inc_menu / "raw").mkdir(parents=True)
            env_lib = {**env, "SCANPACK_LIB_ONLY": "1"}
            p_menu = subprocess.run(
                ["bash", "-c", 'source "$1" && TUI="" && menu_clean', "bash", SCANPACK_SH],
                input="4\ny\n",
                capture_output=True, text=True, env=env_lib,
            )
            self.assertEqual(p_menu.returncode, 0, p_menu.stderr)
            self.assertFalse(inc_menu.exists())
            self.assertTrue(complete.is_dir())

            # Invalid clean target still fails
            p_bad = subprocess.run(
                ["bash", SCANPACK_SH, "auto", "clean", "bogus"],
                capture_output=True, text=True, env=env,
            )
            self.assertNotEqual(p_bad.returncode, 0)

    def test_web_api_clean_incomplete_and_conflict(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rep_root = Path(tmp) / "reports"
            rep_root.mkdir(parents=True, exist_ok=True)
            complete = rep_root / "20261227-110000"
            (complete / "raw").mkdir(parents=True)
            (complete / "summary.json").write_text(json.dumps({"generated_at": "2026-12-27 11:00:00 CST (+0800)", "targets": [], "kpis": {}}), encoding="utf-8")
            (complete / "report.html").write_text("<html>ok</html>", encoding="utf-8")

            inc = rep_root / "20261227-110001"
            (inc / "raw").mkdir(parents=True)

            active_scan = rep_root / "20261227-110002"
            (active_scan / "raw").mkdir(parents=True)
            (active_scan / ".scanning.pid").write_text(str(os.getpid()), encoding="utf-8")

            ctx = web_console.ConsoleContext(root_dir=Path(tmp), bind="127.0.0.1", port=0, token=None)
            srv, t, port = _start_test_server(ctx)
            try:
                host_hdr = f"127.0.0.1:{port}"
                st, _, body = _raw_http_request(
                    "127.0.0.1", port, "POST", "/api/clean",
                    headers={"Host": host_hdr, "Content-Type": "application/json"},
                    body=json.dumps({"target": "incomplete"}).encode("utf-8"),
                )
                self.assertEqual(st, 200, body)
                doc = json.loads(body.decode("utf-8"))
                self.assertTrue(doc["ok"])
                self.assertEqual(doc["deleted_count"], 1)
                self.assertEqual(doc["deleted"], ["20261227-110001"])
                self.assertEqual(doc["skipped_active"], ["20261227-110002"])
                self.assertFalse(inc.exists())
                self.assertTrue(complete.is_dir())
                self.assertTrue(active_scan.is_dir())

                # Conflict when a write job is running
                ctx.jobs._create_job("scan", "busy scan")
                st2, _, body2 = _raw_http_request(
                    "127.0.0.1", port, "POST", "/api/clean",
                    headers={"Host": host_hdr, "Content-Type": "application/json"},
                    body=json.dumps({"target": "incomplete"}).encode("utf-8"),
                )
                self.assertEqual(st2, 409, body2)
            finally:
                _stop_test_server(srv, t)


class TestItem7TextOsvDbAndTrivyJavaDb(unittest.TestCase):
    """Item 7: Text fallback menu includes osv-db; Trivy update also downloads Java DB."""

    def test_text_menu_update_tools_includes_and_runs_osv_db_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = _base_env(tmp)
            env["SCANPACK_LIB_ONLY"] = "1"
            pack_copy = Path(tmp) / "pack"
            pack_copy.mkdir()
            shutil.copy(SCANPACK_SH, pack_copy / "scanpack.sh")
            osv_log = Path(tmp) / "osv_calls.log"
            (pack_copy / "osv_db.py").write_text(
                "import sys\n"
                f"open({str(osv_log)!r}, 'a', encoding='utf-8').write(' '.join(sys.argv[1:]) + '\\n')\n",
                encoding="utf-8",
            )
            (pack_copy / "ubuntu_status.py").write_text(
                "raise SystemExit('ubuntu_status should not run for osv-db only')\n",
                encoding="utf-8",
            )
            proc = subprocess.run(
                ["bash", "-c", 'source "$1" && TUI="" && menu_update_tools', "bash", str(pack_copy / "scanpack.sh")],
                input="osv-db\n",
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("osv-db", proc.stdout)
            self.assertEqual(osv_log.read_text(encoding="utf-8").strip(), "download")
            self.assertNotIn("正在檢查／安裝 OSV-Scanner", proc.stdout)

    def test_trivy_update_downloads_java_db_with_cache_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = _base_env(tmp)
            env["SCANPACK_LIB_ONLY"] = "1"
            pack_copy = Path(tmp) / "pack"
            pack_copy.mkdir()
            shutil.copy(SCANPACK_SH, pack_copy / "scanpack.sh")
            (pack_copy / "ubuntu_status.py").write_text("import sys; sys.exit(0)\n", encoding="utf-8")

            mock_bin = Path(tmp) / "mockbin"
            mock_bin.mkdir()
            # Fake curl returns tag v0.0.0 so install_or_update_binary skips downloading trivy
            (mock_bin / "curl").write_text(
                '#!/usr/bin/env bash\necho \'{"tag_name":"v0.0.0"}\'\n',
                encoding="utf-8",
            )
            (mock_bin / "curl").chmod(0o755)
            env["PATH"] = f"{mock_bin}:{env['PATH']}"

            trivy_log = Path(tmp) / "trivy_calls.jsonl"
            trivy_bin = Path(env["SCANPACK_BIN_DIR"]) / "trivy"
            trivy_bin.write_text(
                "#!/usr/bin/env python3\n"
                "import json, os, sys\n"
                "if sys.argv[1:] == ['--version']:\n"
                "    print('Version: 0.0.0')\n"
                "    sys.exit(0)\n"
                f"with open({str(trivy_log)!r}, 'a', encoding='utf-8') as f:\n"
                "    f.write(json.dumps({'args': sys.argv[1:], 'cache_env': os.environ.get('TRIVY_CACHE_DIR', '')}) + '\\n')\n",
                encoding="utf-8",
            )
            trivy_bin.chmod(0o755)

            proc = subprocess.run(
                ["bash", "-c", 'source "$1" && run_update_selected "trivy"', "bash", str(pack_copy / "scanpack.sh")],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            calls = [json.loads(ln) for ln in trivy_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(calls), 2)
            self.assertEqual(calls[0]["args"], ["image", "--download-db-only", "-q"])
            expected_cache = os.path.join(env["SCANPACK_CACHE_DIR"], "trivy")
            self.assertEqual(calls[1]["args"], ["image", "--download-java-db-only", "--cache-dir", expected_cache, "-q"])
            self.assertEqual(calls[1]["cache_env"], expected_cache)


class TestItem8Py38TarAndWhiptailTui(unittest.TestCase):
    """Item 8: Python 3.8 single .tar scan compatibility and whiptail PTY TUI tests."""

    def test_no_python39_removesuffix_and_single_tar_scan(self) -> None:
        for fname in os.listdir(PACK_DIR):
            if fname.endswith(".py") or fname == "scanpack.sh":
                txt = Path(PACK_DIR, fname).read_text(encoding="utf-8")
                self.assertNotIn(".removesuffix(", txt, fname)
                self.assertNotIn(".removeprefix(", txt, fname)

        with tempfile.TemporaryDirectory() as tmp:
            env = _base_env(tmp)
            trivy = Path(env["SCANPACK_BIN_DIR"]) / "trivy"
            trivy.write_text("#!/usr/bin/env bash\n" + _FAKE_ENGINES["trivy"] + "\nexit 0\n", encoding="utf-8")
            trivy.chmod(0o755)

            tar_path = Path(tmp) / "myapp-1.2.tar"
            manifest_bytes = json.dumps([{"Config": "deadbeef1234567890abcdef.json"}]).encode("utf-8")
            with tarfile.open(tar_path, "w") as tf:
                ti = tarfile.TarInfo("manifest.json")
                ti.size = len(manifest_bytes)
                tf.addfile(ti, __import__("io").BytesIO(manifest_bytes))

            proc = subprocess.run(
                ["bash", SCANPACK_SH, "auto", "scan", "tar", str(tar_path), "trivy"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            rep_dirs = list(Path(env["SCANPACK_REPORT_ROOT"]).glob("*/targets.json"))
            self.assertEqual(len(rep_dirs), 1)
            targets = json.loads(rep_dirs[0].read_text(encoding="utf-8"))
            self.assertEqual(targets[0]["name"], "myapp-1.2")
            runtime = json.loads((rep_dirs[0].parent / "raw" / "myapp-1.2-runtime.json").read_text(encoding="utf-8"))
            self.assertEqual(runtime["image_id"], "deadbeef12345678")

    def test_whiptail_tui_welcome_main_update_osv_db_typo_and_cancel(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = _base_env(tmp)
            mock_bin = Path(tmp) / "mockbin"
            mock_bin.mkdir()
            whiptail_bin = mock_bin / "whiptail"
            whiptail_bin.write_text(_MOCK_WHIPTAIL, encoding="utf-8")
            whiptail_bin.chmod(0o755)
            # Remove dialog fallback ambiguity; put mock whiptail first on PATH
            env["PATH"] = f"{mock_bin}:{env['PATH']}"

            # Install fake trivy so menu_scan passes any_tool_installed()
            trivy = Path(env["SCANPACK_BIN_DIR"]) / "trivy"
            trivy.write_text("#!/usr/bin/env bash\n" + _FAKE_ENGINES["trivy"] + "\nexit 0\n", encoding="utf-8")
            trivy.chmod(0o755)

            # Use a pack copy with stubbed osv_db.py so osv-db download does not touch network
            pack_copy = Path(tmp) / "pack"
            shutil.copytree(PACK_DIR, pack_copy, ignore=shutil.ignore_patterns(".git", "cache", "reports", "work", "tests"))
            osv_dl_log = Path(tmp) / "osv_dl.log"
            (pack_copy / "osv_db.py").write_text(
                "import sys\n"
                f"open({str(osv_dl_log)!r}, 'a', encoding='utf-8').write(' '.join(sys.argv[1:]) + '\\n')\n"
                "def status(root=''): return {}\n",
                encoding="utf-8",
            )
            sh_copy = str(pack_copy / "scanpack.sh")

            def run_scripted(args: list, actions: list, tag: str) -> list:
                log_p = Path(tmp) / f"wt_{tag}.jsonl"
                st_p = Path(tmp) / f"wt_{tag}.state"
                sc_p = Path(tmp) / f"wt_{tag}.json"
                sc_p.write_text(json.dumps(actions), encoding="utf-8")
                run_env = {
                    **env,
                    "MOCK_WHIPTAIL_LOG": str(log_p),
                    "MOCK_WHIPTAIL_STATE": str(st_p),
                    "MOCK_WHIPTAIL_SCRIPT": str(sc_p),
                }
                rc, out_txt = _run_pty_whiptail(sh_copy, args, run_env, timeout=20.0)
                self.assertEqual(rc, 0, f"{tag} exited {rc}: {out_txt}")
                return [json.loads(ln) for ln in log_p.read_text(encoding="utf-8").splitlines() if ln.strip()]

            # Case 1: Welcome msgbox -> Main menu -> Exit ("0")
            calls1 = run_scripted([], [
                {"rc": 0, "out": ""},      # show_welcome
                {"rc": 0, "out": "0\n"},   # main_menu -> 0
            ], "welcome")
            self.assertEqual(calls1[0]["mode"], "msgbox")
            self.assertIn("免責宣告", calls1[0]["title"])
            self.assertEqual(calls1[1]["mode"], "menu")
            self.assertIn("ucss-pack", calls1[1]["title"])

            # Case 2: --skip-welcome -> Update menu -> Update tools checklist (includes osv-db) -> select osv-db -> gauge -> msgbox -> Exit
            calls2 = run_scripted(["--skip-welcome"], [
                {"rc": 0, "out": "1\n"},            # main_menu -> 1 (menu_update)
                {"rc": 0, "out": "1\n"},            # menu_update -> 1 (menu_update_tools)
                {"rc": 0, "out": '"osv-db"\n'},     # menu_update_tools checklist -> osv-db
                {"rc": 0, "out": ""},               # --gauge
                {"rc": 0, "out": ""},               # tui_msg result
                {"rc": 0, "out": "0\n"},            # main_menu -> 0
            ], "update_osvdb")
            checklist_calls = [c for c in calls2 if c["mode"] == "checklist"]
            self.assertEqual(len(checklist_calls), 1)
            self.assertIn("osv-db", checklist_calls[0]["args"])
            self.assertTrue(any(c["mode"] == "gauge" and "XXX" in c["stdin"] for c in calls2))
            self.assertEqual(osv_dl_log.read_text(encoding="utf-8").strip(), "download")

            # Case 3: --skip-welcome -> menu_scan -> local -> invalid engine typo -> error msgbox -> main_menu cancel (rc=1)
            calls3 = run_scripted(["--skip-welcome"], [
                {"rc": 0, "out": "3\n"},              # main_menu -> 3 (menu_scan)
                {"rc": 0, "out": "3\n"},              # target -> 3 (local)
                {"rc": 0, "out": '"trivy" "typo"\n'}, # engine checklist typo
                {"rc": 0, "out": ""},                 # tui_msg "無效的掃描引擎"
                {"rc": 1, "out": ""},                 # main_menu Cancel -> exit 0
            ], "typo_cancel")
            msg_titles = [c["title"] for c in calls3 if c["mode"] == "msgbox"]
            self.assertIn("無效的掃描引擎", msg_titles)
            self.assertEqual(os.listdir(env["SCANPACK_REPORT_ROOT"]), [])


if __name__ == "__main__":
    unittest.main()
