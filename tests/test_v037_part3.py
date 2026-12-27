#!/usr/bin/env python3
"""Unit tests for v0.3.7 acceptance repairs (Items 1-4 & 6 mutation tests)."""
from __future__ import annotations

import io
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
PACK_DIR = os.path.dirname(TESTS_DIR)
SCANPACK_SH = os.path.join(PACK_DIR, "scanpack.sh")

if PACK_DIR not in sys.path:
    sys.path.insert(0, PACK_DIR)
if TESTS_DIR not in sys.path:
    sys.path.insert(0, TESTS_DIR)

import osv_db  # noqa: E402
import report_gen  # noqa: E402
import web_console  # noqa: E402
from test_batch5 import (  # noqa: E402
    _FAKE_ENGINES,
    _extract_cookie_value,
    _raw_http_request,
    _start_test_server,
    _stop_test_server,
)
from tests.test_v037_part2 import _MOCK_WHIPTAIL, _base_env, _run_pty_whiptail  # noqa: E402


def _make_pack_copy(tmp: str) -> tuple[Path, dict]:
    env = _base_env(tmp)
    pack_copy = Path(tmp) / "pack"
    shutil.copytree(
        PACK_DIR,
        pack_copy,
        ignore=shutil.ignore_patterns(".git", "cache", "reports", "work", "tests"),
    )
    return pack_copy, env


class TestItem1UpdateFailureMenusAndScanAudit(unittest.TestCase):
    """Item 1: Explicit exit-code checks, no false [完成], summary list, and menus stay open on failure."""

    def test_text_menu_update_failure_shows_fail_no_complete_and_stays_in_menu(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pack_copy, env = _make_pack_copy(tmp)
            # Failing osv_db.py
            (pack_copy / "osv_db.py").write_text(
                "import sys\nprint('[失敗] PyPI：mock download error')\nsys.exit(1)\n",
                encoding="utf-8",
            )
            proc = subprocess.run(
                ["bash", str(pack_copy / "scanpack.sh"), "--skip-welcome"],
                input="1\n1\nosv-db\n0\n",
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("[失敗]", proc.stdout)
            self.assertNotIn("[完成]", proc.stdout)
            self.assertIn("更新彙整", proc.stdout)
            self.assertIn("成功項目（0）：無", proc.stdout)
            self.assertIn("失敗項目（1）：OSV 離線資料庫", proc.stdout)
            # Main menu was displayed again after failure and exited cleanly only on '0'
            self.assertGreaterEqual(proc.stdout.count("=== ucss-pack v"), 2)
            self.assertIn("Bye!", proc.stdout)

    def test_whiptail_menu_update_failure_shows_fail_no_complete_and_stays_in_menu(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pack_copy, env = _make_pack_copy(tmp)
            (pack_copy / "osv_db.py").write_text(
                "import sys\nprint('[失敗] Ubuntu：mock network error')\nsys.exit(1)\n",
                encoding="utf-8",
            )
            mock_bin = Path(tmp) / "mockbin"
            mock_bin.mkdir()
            wt = mock_bin / "whiptail"
            wt.write_text(_MOCK_WHIPTAIL, encoding="utf-8")
            wt.chmod(0o755)
            env["PATH"] = f"{mock_bin}:{env['PATH']}"

            log_p = Path(tmp) / "wt.jsonl"
            st_p = Path(tmp) / "wt.state"
            sc_p = Path(tmp) / "wt.json"
            actions = [
                {"rc": 0, "out": "1\n"},            # main_menu -> 1 (menu_update)
                {"rc": 0, "out": "1\n"},            # menu_update -> 1 (menu_update_tools)
                {"rc": 0, "out": '"osv-db"\n'},     # checklist -> osv-db
                {"rc": 0, "out": ""},               # --gauge
                {"rc": 0, "out": ""},               # --msgbox result
                {"rc": 0, "out": "0\n"},            # main_menu -> 0 (must still be in main_menu!)
            ]
            sc_p.write_text(json.dumps(actions), encoding="utf-8")
            run_env = {
                **env,
                "MOCK_WHIPTAIL_LOG": str(log_p),
                "MOCK_WHIPTAIL_STATE": str(st_p),
                "MOCK_WHIPTAIL_SCRIPT": str(sc_p),
            }
            rc, out_txt = _run_pty_whiptail(str(pack_copy / "scanpack.sh"), ["--skip-welcome"], run_env, timeout=20.0)
            self.assertEqual(rc, 0, out_txt)
            calls = [json.loads(ln) for ln in log_p.read_text(encoding="utf-8").splitlines() if ln.strip()]
            msg_calls = [c for c in calls if c["mode"] == "msgbox"]
            self.assertEqual(len(msg_calls), 1)
            result_msg = " ".join(msg_calls[0]["args"])
            self.assertIn("有項目失敗", msg_calls[0]["title"])
            self.assertIn("[失敗]", result_msg)
            self.assertNotIn("[完成]", result_msg)
            self.assertIn("成功項目（0）：無", result_msg)
            self.assertIn("失敗項目（1）：OSV 離線資料庫", result_msg)
            # Confirm main_menu appeared twice (before update and after failure)
            main_menus = [c for c in calls if c["mode"] == "menu" and "ucss-pack v" in c["title"]]
            self.assertEqual(len(main_menus), 2)

    def test_menu_scan_report_gen_failure_under_or_true_does_not_claim_success(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pack_copy, env = _make_pack_copy(tmp)
            trivy = Path(env["SCANPACK_BIN_DIR"]) / "trivy"
            trivy.write_text("#!/usr/bin/env bash\n" + _FAKE_ENGINES["trivy"] + "\nexit 0\n", encoding="utf-8")
            trivy.chmod(0o755)
            col_src = Path(tmp) / "col_src"
            (col_src / "host-a" / "etc").mkdir(parents=True)
            (col_src / "host-a" / "etc" / "os-release").write_text('ID=rocky\nVERSION_ID="9.4"\n', encoding="utf-8")

            # Replace report_gen.py with one that fails on `report`
            (pack_copy / "report_gen.py").write_text(
                "import sys\n"
                "if len(sys.argv) > 1 and sys.argv[1] == 'report':\n"
                "    print('mock report failure', file=sys.stderr)\n"
                "    sys.exit(42)\n"
                "if len(sys.argv) > 1 and sys.argv[1] == 'clean_incomplete_reports':\n"
                "    pass\n",
                encoding="utf-8",
            )
            proc = subprocess.run(
                ["bash", str(pack_copy / "scanpack.sh"), "--skip-welcome"],
                input=f"3\n1\n{col_src}\ntrivy\n1\n0\n",
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertNotIn("REPORT_DIR=", proc.stdout)
            self.assertNotIn("掃描完成。", proc.stdout)
            self.assertIn("報告產生失敗", proc.stderr)
            self.assertIn("[失敗] 掃描未完成", proc.stderr)
            self.assertIn("Bye!", proc.stdout)


class TestItem2AutoUpdateFaultToleranceAndTrivySplit(unittest.TestCase):
    """Item 2: auto update continues on failure, returns non-zero, and splits Trivy main DB / Java DB."""

    def _setup_mock_pack(self, tmp: str, fail_db_mode: str) -> tuple[Path, dict, Path]:
        pack_copy, env = _make_pack_copy(tmp)
        (pack_copy / "ubuntu_status.py").write_text(
            "import sys\nprint('mock ubuntu ok')\nsys.exit(0)\n", encoding="utf-8"
        )
        (pack_copy / "osv_db.py").write_text(
            "import sys\n"
            "if len(sys.argv) > 1 and sys.argv[1] == 'download':\n"
            "    print('[完成] OSV 離線資料庫已更新：Ubuntu（MD5 驗證通過）')\n"
            "def resolve_ecosystems(x): return list(x)\n"
            "def status(root=''): return {}\n",
            encoding="utf-8",
        )
        mock_bin = Path(tmp) / "mockbin"
        mock_bin.mkdir()
        (mock_bin / "curl").write_text('#!/usr/bin/env bash\necho \'{"tag_name":"v0.0.0"}\'\n', encoding="utf-8")
        (mock_bin / "curl").chmod(0o755)
        env["PATH"] = f"{mock_bin}:{env['PATH']}"

        calls_log = Path(tmp) / "trivy_calls.jsonl"
        trivy = Path(env["SCANPACK_BIN_DIR"]) / "trivy"
        trivy.write_text(
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            "args = sys.argv[1:]\n"
            "if args == ['--version']:\n"
            "    print('Version: 0.0.0')\n"
            "    sys.exit(0)\n"
            f"with open({str(calls_log)!r}, 'a', encoding='utf-8') as f:\n"
            "    f.write(json.dumps(args) + '\\n')\n"
            f"mode = {fail_db_mode!r}\n"
            "if '--download-db-only' in args and mode == 'fail_main':\n"
            "    print('mock main db failure', file=sys.stderr)\n"
            "    sys.exit(7)\n"
            "if '--download-java-db-only' in args and mode == 'fail_java':\n"
            "    print('mock java db failure', file=sys.stderr)\n"
            "    sys.exit(8)\n"
            "sys.exit(0)\n",
            encoding="utf-8",
        )
        trivy.chmod(0o755)
        return pack_copy, env, calls_log

    def test_auto_update_main_db_fails_java_db_and_osv_db_and_ubuntu_continue(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pack_copy, env, calls_log = self._setup_mock_pack(tmp, "fail_main")
            proc = subprocess.run(
                ["bash", str(pack_copy / "scanpack.sh"), "auto", "update", "trivy", "osv-db", "Ubuntu"],
                capture_output=True, text=True, env=env,
            )
            self.assertNotEqual(proc.returncode, 0)
            calls = [json.loads(ln) for ln in calls_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(calls), 2)
            self.assertIn("[失敗] Trivy 主資料庫更新失敗（exit 7）", proc.stdout)
            self.assertNotIn("[完成] Trivy 主資料庫", proc.stdout)
            self.assertIn("[完成] Trivy Java 資料庫已更新", proc.stdout)
            self.assertIn("[完成] OSV 離線資料庫已更新：Ubuntu", proc.stdout)
            self.assertIn("[完成] Canonical Ubuntu 官方漏洞狀態索引已更新", proc.stdout)
            self.assertIn("成功項目（4）：Trivy 執行檔、Trivy Java 資料庫、OSV 離線資料庫、Canonical Ubuntu 官方索引", proc.stdout)
            self.assertIn("失敗項目（1）：Trivy 主資料庫（exit 7）", proc.stdout)

    def test_auto_update_java_db_fails_main_db_succeeds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pack_copy, env, _ = self._setup_mock_pack(tmp, "fail_java")
            proc = subprocess.run(
                ["bash", str(pack_copy / "scanpack.sh"), "auto", "update", "trivy"],
                capture_output=True, text=True, env=env,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("[完成] Trivy 主資料庫已更新", proc.stdout)
            self.assertIn("[失敗] Trivy Java 資料庫更新失敗（exit 8）", proc.stdout)
            self.assertNotIn("[完成] Trivy Java 資料庫", proc.stdout)
            self.assertIn("成功項目（3）：Trivy 執行檔、Trivy 主資料庫、Canonical Ubuntu 官方索引", proc.stdout)
            self.assertIn("失敗項目（1）：Trivy Java 資料庫（exit 8）", proc.stdout)

    def test_auto_update_all_succeed_returns_zero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pack_copy, env, _ = self._setup_mock_pack(tmp, "ok")
            proc = subprocess.run(
                ["bash", str(pack_copy / "scanpack.sh"), "auto", "update", "trivy", "osv-db", "Ubuntu"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            self.assertIn("失敗項目（0）：無", proc.stdout)
            self.assertIn("[完成] Trivy 主資料庫已更新", proc.stdout)
            self.assertIn("[完成] Trivy Java 資料庫已更新", proc.stdout)


class TestItem3SixMutationTests(unittest.TestCase):
    """Item 3 (a-f): Six intent-verifying tests designed to fail if protections are removed."""

    def test_3a_reports_endpoint_rejects_forged_logged_out_and_expired_cookies(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rep_dir = Path(tmp) / "reports" / "20261227-130000"
            rep_dir.mkdir(parents=True, exist_ok=True)
            (rep_dir / "report.html").write_text("<html><body>SECRET_REPORT_BODY</body></html>", encoding="utf-8")

            ctx = web_console.ConsoleContext(
                root_dir=Path(tmp),
                bind="0.0.0.0",
                port=0,
                token=None,
                session_ttl_seconds=0.15,
            )
            srv, t, port = _start_test_server(ctx)
            try:
                host_hdr = f"127.0.0.1:{port}"
                target_path = "/reports/20261227-130000/report.html"

                # 1) Forged cookie & raw token stuffed into cookie -> MUST be 401
                for bad_cookie in ("forged-nonexistent-sid", ctx.token):
                    st, _, body = _raw_http_request(
                        "127.0.0.1", port, "GET", target_path,
                        headers={"Host": host_hdr, "Cookie": f"{web_console.COOKIE_NAME}={bad_cookie}"},
                    )
                    self.assertEqual(st, 401, f"Must reject forged cookie {bad_cookie!r}")
                    self.assertNotIn(b"SECRET_REPORT_BODY", body)

                # 2) Valid login -> 200, then logout -> 401
                st_in, hdrs_in, _ = _raw_http_request(
                    "127.0.0.1", port, "POST", "/api/auth/login",
                    headers={"Host": host_hdr, "Content-Type": "application/json"},
                    body=json.dumps({"token": ctx.token}).encode("utf-8"),
                )
                self.assertEqual(st_in, 200)
                sid1 = _extract_cookie_value(hdrs_in.get("set-cookie", ""), web_console.COOKIE_NAME)
                st_ok, _, body_ok = _raw_http_request(
                    "127.0.0.1", port, "GET", target_path,
                    headers={"Host": host_hdr, "Cookie": f"{web_console.COOKIE_NAME}={sid1}"},
                )
                self.assertEqual(st_ok, 200)
                self.assertIn(b"SECRET_REPORT_BODY", body_ok)

                st_out, _, _ = _raw_http_request(
                    "127.0.0.1", port, "POST", "/api/logout",
                    headers={
                        "Host": host_hdr,
                        "Content-Type": "application/json",
                        "Cookie": f"{web_console.COOKIE_NAME}={sid1}",
                    },
                    body=b"{}",
                )
                self.assertEqual(st_out, 200)
                st_after_logout, _, body_after_logout = _raw_http_request(
                    "127.0.0.1", port, "GET", target_path,
                    headers={"Host": host_hdr, "Cookie": f"{web_console.COOKIE_NAME}={sid1}"},
                )
                self.assertEqual(st_after_logout, 401)
                self.assertNotIn(b"SECRET_REPORT_BODY", body_after_logout)

                # 3) Expired session cookie -> 401
                st_in2, hdrs_in2, _ = _raw_http_request(
                    "127.0.0.1", port, "POST", "/api/auth/login",
                    headers={"Host": host_hdr, "Content-Type": "application/json"},
                    body=json.dumps({"token": ctx.token}).encode("utf-8"),
                )
                self.assertEqual(st_in2, 200)
                sid2 = _extract_cookie_value(hdrs_in2.get("set-cookie", ""), web_console.COOKIE_NAME)
                time.sleep(0.25)
                st_expired, _, body_expired = _raw_http_request(
                    "127.0.0.1", port, "GET", target_path,
                    headers={"Host": host_hdr, "Cookie": f"{web_console.COOKIE_NAME}={sid2}"},
                )
                self.assertEqual(st_expired, 401)
                self.assertNotIn(b"SECRET_REPORT_BODY", body_expired)
            finally:
                _stop_test_server(srv, t)

    def test_3b_send_file_stream_sets_download_timeout_and_restores_request_timeout(self) -> None:
        self.assertEqual(web_console.REQUEST_TIMEOUT_SECONDS, 30.0)
        self.assertGreater(web_console.DOWNLOAD_WRITE_TIMEOUT_SECONDS, 30.0)

        with tempfile.TemporaryDirectory() as tmp:
            fp = Path(tmp) / "large.csv"
            payload = b"a" * (web_console.STREAM_CHUNK_SIZE * 2 + 123)
            fp.write_bytes(payload)

            def _run_stream(fail_on_write: int | None = None):
                events = []
                handler = web_console.ConsoleHandler.__new__(web_console.ConsoleHandler)
                handler.command = "GET"
                handler.close_connection = False

                class _SpyRequest:
                    def settimeout(self, val):
                        events.append(("settimeout", val))

                class _SpyWfile:
                    def __init__(self):
                        self.buf = bytearray()
                        self.writes = 0

                    def write(self, data):
                        self.writes += 1
                        events.append(("write", len(data)))
                        if fail_on_write is not None and self.writes >= fail_on_write:
                            raise BrokenPipeError("client disconnected")
                        self.buf.extend(data)

                    def flush(self):
                        events.append(("flush", 0))

                handler.request = _SpyRequest()
                handler.wfile = _SpyWfile()
                handler.send_response = lambda code: events.append(("status", int(code)))
                handler.send_header = lambda k, v: None
                handler.end_headers = lambda: events.append(("end_headers", 0))

                handler._send_file_stream(fp, "text/csv; charset=utf-8")
                return events, bytes(handler.wfile.buf), handler.close_connection

            # Normal streaming
            events, written, closed = _run_stream()
            self.assertFalse(closed)
            self.assertEqual(written, payload)
            timeout_events = [(idx, val) for idx, (kind, val) in enumerate(events) if kind == "settimeout"]
            write_indices = [idx for idx, (kind, _) in enumerate(events) if kind == "write"]
            self.assertGreaterEqual(len(write_indices), 3)
            self.assertGreaterEqual(len(timeout_events), 2)
            # First settimeout must be DOWNLOAD_WRITE_TIMEOUT_SECONDS (> 30s) BEFORE first write
            first_to_idx, first_to_val = timeout_events[0]
            self.assertEqual(first_to_val, web_console.DOWNLOAD_WRITE_TIMEOUT_SECONDS)
            self.assertGreater(first_to_val, 30.0)
            self.assertLess(first_to_idx, write_indices[0])
            # Final settimeout must restore REQUEST_TIMEOUT_SECONDS (30s) AFTER last write
            last_to_idx, last_to_val = timeout_events[-1]
            self.assertEqual(last_to_val, web_console.REQUEST_TIMEOUT_SECONDS)
            self.assertGreater(last_to_idx, write_indices[-1])

            # BrokenPipeError mid-stream must STILL restore REQUEST_TIMEOUT_SECONDS
            events_err, _, closed_err = _run_stream(fail_on_write=2)
            self.assertTrue(closed_err)
            timeout_vals_err = [val for kind, val in events_err if kind == "settimeout"]
            self.assertEqual(
                timeout_vals_err,
                [web_console.DOWNLOAD_WRITE_TIMEOUT_SECONDS, web_console.REQUEST_TIMEOUT_SECONDS],
            )

    def test_3c_clean_incomplete_reports_skips_symlink_and_preserves_external_target(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rep_root = Path(tmp) / "reports"
            rep_root.mkdir(parents=True)

            ext_target = Path(tmp) / "external_data"
            (ext_target / "raw").mkdir(parents=True)
            sentinel = ext_target / "raw" / "keep.txt"
            sentinel.write_text("DO_NOT_DELETE", encoding="utf-8")

            sym = rep_root / "20261227-symlink-dir"
            os.symlink(str(ext_target), str(sym))

            real_inc = rep_root / "20261227-real-incomplete"
            (real_inc / "raw").mkdir(parents=True)

            res = report_gen.clean_incomplete_reports(str(rep_root))
            self.assertEqual(res["deleted"], ["20261227-real-incomplete"])
            self.assertFalse(real_inc.exists())
            self.assertTrue(sym.is_symlink())
            self.assertEqual(os.readlink(sym), str(ext_target))
            self.assertTrue(ext_target.is_dir())
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "DO_NOT_DELETE")

    def test_3d_osv_db_slim_returns_3_on_crc32_tampered_non_os_zip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cache_root = Path(tmp) / "osv_cache"
            pypi_zip = Path(osv_db.db_path(str(cache_root), "PyPI"))
            pypi_zip.parent.mkdir(parents=True, exist_ok=True)

            entry_name = "PYSEC-2026-0001.json"
            entry_data = b'{"id":"PYSEC-2026-0001","affected":[{"package":{"name":"requests"}}]}'
            with zipfile.ZipFile(pypi_zip, "w", compression=zipfile.ZIP_STORED) as zf:
                zf.writestr(entry_name, entry_data)

            # Tamper CRC32 in both local file header and central directory so ZipFile() opens cleanly
            # and only testzip() detects the bad entry CRC32.
            raw = bytearray(pypi_zip.read_bytes())
            lfh_sig = raw.find(b"PK\x03\x04")
            cdh_sig = raw.find(b"PK\x01\x02")
            self.assertNotEqual(lfh_sig, -1)
            self.assertNotEqual(cdh_sig, -1)
            bad_crc = struct.pack("<I", 0xDEADBEEF)
            raw[lfh_sig + 14:lfh_sig + 18] = bad_crc
            raw[cdh_sig + 16:cdh_sig + 20] = bad_crc
            pypi_zip.write_bytes(bytes(raw))

            with zipfile.ZipFile(pypi_zip) as check_zf:
                self.assertEqual(check_zf.namelist(), [entry_name])
                self.assertEqual(check_zf.testzip(), entry_name)

            sbom = Path(tmp) / "sbom.cdx.json"
            sbom.write_text(
                json.dumps({
                    "bomFormat": "CycloneDX",
                    "components": [{"name": "requests", "purl": "pkg:pypi/requests@2.31.0"}],
                }),
                encoding="utf-8",
            )
            outdir = Path(tmp) / "slim_out"
            outdir.mkdir()

            old_env = os.environ.get("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY")
            os.environ["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"] = str(cache_root)
            try:
                rc = osv_db.main(["slim", str(sbom), str(outdir)])
            finally:
                if old_env is None:
                    os.environ.pop("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY", None)
                else:
                    os.environ["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"] = old_env

            self.assertEqual(rc, 3)

    def test_3e_run_scan_job_uses_normalized_engines_list(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = _base_env(tmp)
            env["SCANPACK_LIB_ONLY"] = "1"
            for name in ("trivy", "syft", "grype", "osv-scanner"):
                p = Path(env["SCANPACK_BIN_DIR"]) / name
                p.write_text("#!/usr/bin/env bash\n" + _FAKE_ENGINES[name] + "\nexit 0\n", encoding="utf-8")
                p.chmod(0o755)

            col_src = Path(tmp) / "col_src"
            (col_src / "host-a" / "etc").mkdir(parents=True)
            (col_src / "host-a" / "etc" / "os-release").write_text('ID=rocky\nVERSION_ID="9.4"\n', encoding="utf-8")

            seen_engines_file = Path(tmp) / "seen_engines.txt"
            bash_cmd = (
                f'source "{SCANPACK_SH}"; '
                'eval "$(declare -f scan_rootfs_target | sed \'1s/scan_rootfs_target/_orig_scan_rootfs_target/\')"; '
                'scan_rootfs_target() { '
                f'  printf "%s\\n" "$4" > {str(seen_engines_file)!r}; '
                '  _orig_scan_rootfs_target "$@"; '
                '}; '
                f'run_scan_job "collected" {str(col_src)!r} \' "trivy" , grype , trivy \' false ""'
            )
            proc = subprocess.run(["bash", "-c", bash_cmd], capture_output=True, text=True, env=env)
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            self.assertEqual(seen_engines_file.read_text(encoding="utf-8").strip(), "trivy,grype")
            eng_files = list(Path(env["SCANPACK_REPORT_ROOT"]).glob("*/raw/host-a-engines.json"))
            self.assertEqual(len(eng_files), 1)
            statuses = {k: v["status"] for k, v in json.loads(eng_files[0].read_text(encoding="utf-8")).items()}
            self.assertEqual(statuses, {"trivy": "ok", "syft": "ok", "grype": "ok", "osv": "not_selected"})

    def test_3f_menu_update_tools_gauge_subshell_clears_temp_paths_and_resets_trap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pack_copy, env = _make_pack_copy(tmp)
            env["SCANPACK_LIB_ONLY"] = "1"
            mock_bin = Path(tmp) / "mockbin"
            mock_bin.mkdir()
            wt = mock_bin / "whiptail"
            wt.write_text(_MOCK_WHIPTAIL, encoding="utf-8")
            wt.chmod(0o755)
            env["PATH"] = f"{mock_bin}:{env['PATH']}"

            parent_tmp = Path(tmp) / "parent_temp_file.tmp"
            parent_tmp.write_text("PARENT_KEEP", encoding="utf-8")
            child_tmp = Path(tmp) / "child_temp_file.tmp"
            msgbox_capture = Path(tmp) / "msgbox.json"

            log_p = Path(tmp) / "wt.jsonl"
            st_p = Path(tmp) / "wt.state"
            sc_p = Path(tmp) / "wt.json"
            actions = [
                {"rc": 0, "out": '"trivy"\n'},  # checklist
                {"rc": 0, "out": ""},           # --gauge
                {"rc": 0, "out": ""},           # --msgbox
            ]
            sc_p.write_text(json.dumps(actions), encoding="utf-8")
            run_env = {
                **env,
                "MOCK_WHIPTAIL_LOG": str(log_p),
                "MOCK_WHIPTAIL_STATE": str(st_p),
                "MOCK_WHIPTAIL_SCRIPT": str(sc_p),
            }

            probe_out = Path(tmp) / "probe_result.txt"
            bash_cmd = (
                f'source "{pack_copy / "scanpack.sh"}"; '
                'TUI="whiptail"; '
                f'_TEMP_PATHS+=({str(parent_tmp)!r}); '
                'install_or_update_binary() { '
                f'  touch {str(child_tmp)!r}; '
                f'  _TEMP_PATHS+=({str(child_tmp)!r}); '
                '  local sub_pid; '
                '  sub_pid="$(sh -c \'echo $PPID\')"; '
                '  kill -TERM "$sub_pid"; '
                '}; '
                'menu_update_tools; '
                f'{{ test -f {str(parent_tmp)!r} && echo "PARENT_OK" || echo "PARENT_DELETED"; '
                f'  test ! -e {str(child_tmp)!r} && echo "CHILD_CLEANED" || echo "CHILD_LEAKED"; }} > {str(probe_out)!r}'
            )
            proc = subprocess.run(["bash", "-c", bash_cmd], capture_output=True, text=True, env=run_env)
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            probe_lines = probe_out.read_text(encoding="utf-8").splitlines()
            self.assertEqual(probe_lines, ["PARENT_OK", "CHILD_CLEANED"])
            self.assertFalse(child_tmp.exists())

            calls = [json.loads(ln) for ln in log_p.read_text(encoding="utf-8").splitlines() if ln.strip()]
            msg_calls = [c for c in calls if c["mode"] == "msgbox"]
            self.assertEqual(len(msg_calls), 1)
            self.assertIn("有項目失敗", msg_calls[0]["title"])


class TestItem4AutoCollectEnginesTypo(unittest.TestCase):
    """Item 4: auto collect --engines typo error message must include user's invalid string."""

    def test_auto_collect_engines_typo_shows_exact_input(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = _base_env(tmp)
            for args in (
                ["auto", "collect", "--engines", "trivy,typodemo"],
                ["auto", "collect", "--scan", "--engines=bogus_eng"],
            ):
                with self.subTest(args=args):
                    proc = subprocess.run(
                        ["bash", SCANPACK_SH, *args],
                        capture_output=True,
                        text=True,
                        env=env,
                    )
                    self.assertEqual(proc.returncode, 2)
                    self.assertIn("無效的掃描引擎", proc.stderr)
                    bad_tok = args[-1].split("=", 1)[-1]
                    self.assertIn(bad_tok, proc.stderr)
                    self.assertNotIn("無效的掃描引擎 ''", proc.stderr)


if __name__ == "__main__":
    unittest.main()
