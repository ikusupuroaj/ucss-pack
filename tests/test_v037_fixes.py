#!/usr/bin/env python3
"""Unit tests for v0.3.7 fixes (Items 1-5)."""
from __future__ import annotations

import hashlib
import http.client
from http.cookies import SimpleCookie
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
PACK_DIR = os.path.dirname(TESTS_DIR)
SCANPACK_SH = os.path.join(PACK_DIR, "scanpack.sh")

if PACK_DIR not in sys.path:
    sys.path.insert(0, PACK_DIR)
if TESTS_DIR not in sys.path:
    sys.path.insert(0, TESTS_DIR)

import report_gen  # noqa: E402
import ubuntu_status  # noqa: E402
import web_console  # noqa: E402
from test_batch3 import (  # noqa: E402
    _build_osv_tar,
    _extract_embedded_data,
    _run_report_js_probe,
    _write_host,
)
from test_batch5 import (  # noqa: E402
    _FAKE_ENGINES,
    _extract_cookie_value,
    _raw_http_request,
    _start_test_server,
    _stop_test_server,
)


class TestItem1LargeFileStreamingAndTimeout(unittest.TestCase):
    """Item 1: Large file downloads must stream in chunks with relaxed write timeout, while keeping slow-request timeout."""

    def test_large_file_streaming_chunks_and_timeouts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rep_dir = Path(tmp) / "reports" / "20261227-100000"
            rep_dir.mkdir(parents=True, exist_ok=True)
            # 512 KiB deterministic CSV payload (> STREAM_CHUNK_SIZE)
            chunk_unit = ("host-a,CVE-2026-0001,openssl,1.0,HIGH,available,fix\n" * 200).encode("utf-8")
            payload = chunk_unit * 55  # ~550 KiB
            expected_sha = hashlib.sha256(payload).hexdigest()
            csv_path = rep_dir / "findings.csv"
            csv_path.write_bytes(payload)

            timeout_calls = []
            write_sizes = []
            orig_settimeout = socket.socket.settimeout

            def _spy_settimeout(sock_self, val):
                timeout_calls.append(val)
                return orig_settimeout(sock_self, val)

            orig_send_stream = web_console.ConsoleHandler._send_file_stream

            def _spy_send_stream(handler_self, path, content_type):
                orig_write = handler_self.wfile.write

                def _counting_write(data):
                    write_sizes.append(len(data))
                    return orig_write(data)

                handler_self.wfile.write = _counting_write
                return orig_send_stream(handler_self, path, content_type)

            ctx = web_console.ConsoleContext(root_dir=Path(tmp), bind="127.0.0.1", port=0, token=None)
            with mock.patch.object(web_console, "REQUEST_TIMEOUT_SECONDS", 0.25), \
                 mock.patch.object(web_console, "DOWNLOAD_WRITE_TIMEOUT_SECONDS", 5.0), \
                 mock.patch.object(web_console, "STREAM_CHUNK_SIZE", 8192), \
                 mock.patch.object(socket.socket, "settimeout", _spy_settimeout), \
                 mock.patch.object(web_console.ConsoleHandler, "_send_file_stream", _spy_send_stream):
                srv, t, port = _start_test_server(ctx)
                try:
                    # 1) HEAD returns exact Content-Length with empty body
                    st_head, hdrs_head, body_head = _raw_http_request(
                        "127.0.0.1", port, "HEAD", "/reports/20261227-100000/findings.csv",
                        headers={"Host": f"127.0.0.1:{port}"},
                    )
                    self.assertEqual(st_head, 200)
                    self.assertEqual(int(hdrs_head.get("content-length", "0")), len(payload))
                    self.assertEqual(body_head, b"")

                    # 2) Slow consumer pausing longer than REQUEST_TIMEOUT_SECONDS (0.25s) mid-download still succeeds
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    try:
                        conn.request("GET", "/reports/20261227-100000/findings.csv", headers={"Host": f"127.0.0.1:{port}"})
                        resp = conn.getresponse()
                        self.assertEqual(resp.status, 200)
                        self.assertEqual(int(resp.getheader("Content-Length", "0")), len(payload))
                        buf = bytearray()
                        first_part = resp.read(32768)
                        buf.extend(first_part)
                        time.sleep(0.4)  # Longer than REQUEST_TIMEOUT_SECONDS=0.25
                        while True:
                            part = resp.read(65536)
                            if not part:
                                break
                            buf.extend(part)
                        self.assertEqual(len(buf), len(payload))
                        self.assertEqual(hashlib.sha256(bytes(buf)).hexdigest(), expected_sha)
                    finally:
                        conn.close()

                    # Verify chunked streaming writes (never read whole file into one write)
                    self.assertGreater(len(write_sizes), 10)
                    self.assertTrue(all(sz <= 8192 for sz in write_sizes))
                    # Verify both REQUEST_TIMEOUT_SECONDS and DOWNLOAD_WRITE_TIMEOUT_SECONDS were applied
                    self.assertIn(0.25, timeout_calls)
                    self.assertIn(5.0, timeout_calls)

                    # 3) Slowloris incomplete request header still times out quickly under REQUEST_TIMEOUT_SECONDS
                    raw_sock = socket.create_connection(("127.0.0.1", port), timeout=3.0)
                    try:
                        raw_sock.sendall(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n")
                        t0 = time.monotonic()
                        leftover = raw_sock.recv(1024)
                        elapsed = time.monotonic() - t0
                        # Server closed connection after ~0.25s request read timeout (not 5s)
                        self.assertLess(elapsed, 2.0)
                        self.assertEqual(leftover, b"")
                    finally:
                        raw_sock.close()
                finally:
                    _stop_test_server(srv, t)


class TestItem2DiffCanonicalIndexMismatchNotice(unittest.TestCase):
    """Item 2: Warn when exactly one of two compared reports has a valid Canonical index."""

    @staticmethod
    def _make_summary(rep_dir: str, gen_at: str, ubuntu_status_str: str, present: bool) -> dict:
        return {
            "schema_version": report_gen.SCHEMA_VERSION,
            "generated_at": gen_at,
            "report_dir": rep_dir,
            "db_metadata": {
                "ubuntu": {
                    "present": present,
                    "status": ubuntu_status_str,
                    "freshness": ubuntu_status_str,
                    "updated_date": "2026-12-26" if ubuntu_status_str in ("ok", "stale") else "",
                }
            },
            "targets": ["web-01"],
            "target_meta": {"web-01": {"target_uid": "uid-web-01", "kind": "host-collected", "image_id": ""}},
            "active_keys": ["web-01|CVE-2026-1001|deb|curl"],
            "excepted_keys": [],
            "key_meta": {
                "web-01|CVE-2026-1001|deb|curl": {
                    "target": "web-01",
                    "id": "CVE-2026-1001",
                    "package": "curl",
                    "pkg_key": "curl",
                    "severity": "HIGH",
                    "fixed": True,
                    "fixed_version": "8.5.0-2",
                    "fix_status": "available" if ubuntu_status_str in ("ok", "stale") else "unknown",
                    "engines": ["trivy"],
                }
            },
            "excepted_meta": {},
            "packages": {},
        }

    def test_four_canonical_index_combinations_in_cmd_diff_and_cmd_report(self) -> None:
        scenarios = [
            ("both_ok", ("ok", True), ("ok", True), False),
            ("both_missing", ("missing", False), ("missing", False), False),
            ("both_corrupted_vs_missing", ("corrupted", True), ("missing", False), False),
            ("only_new_has", ("missing", False), ("ok", True), True),
            ("only_new_has_old_corrupted", ("corrupted", True), ("ok", True), True),
            ("only_old_has", ("ok", True), ("missing", False), True),
            ("only_old_has_new_corrupted", ("stale", True), ("corrupted", True), True),
        ]

        for name, (old_st, old_pres), (new_st, new_pres), expect_warn in scenarios:
            with self.subTest(scenario=name), tempfile.TemporaryDirectory() as tmp:
                base_doc = self._make_summary("20261226-100000", "2026-12-26 10:00:00 CST (+0800)", old_st, old_pres)
                new_doc = self._make_summary("20261227-100000", "2026-12-27 10:00:00 CST (+0800)", new_st, new_pres)
                base_path = os.path.join(tmp, "base_summary.json")
                new_path = os.path.join(tmp, "new_summary.json")
                with open(base_path, "w", encoding="utf-8") as f:
                    json.dump(base_doc, f, ensure_ascii=False)
                with open(new_path, "w", encoding="utf-8") as f:
                    json.dump(new_doc, f, ensure_ascii=False)

                # 1) Backend build_per_host_diff
                diff_res = report_gen.build_per_host_diff(new_doc, base_path)
                self.assertEqual(diff_res["canonical_index_mismatch"], expect_warn)
                if expect_warn:
                    self.assertIn("Canonical", diff_res["canonical_index_mismatch_message"])
                    self.assertIn("資料來源", diff_res["canonical_index_mismatch_message"])
                else:
                    self.assertEqual(diff_res["canonical_index_mismatch_message"], "")

                # 2) cmd_diff HTML & stdout
                diff_out = os.path.join(tmp, "diff_out")
                stdout_buf = []
                orig_print = print
                with mock.patch("builtins.print", side_effect=lambda *a, **kw: stdout_buf.append(" ".join(str(x) for x in a))):
                    report_gen.cmd_diff(base_path, new_path, diff_out)
                diff_html = Path(diff_out, "diff.html").read_text(encoding="utf-8")
                joined_stdout = "\n".join(stdout_buf)
                if expect_warn:
                    self.assertIn("僅一方套用 Canonical 官方索引", diff_html)
                    self.assertIn("DIFF_CANONICAL_NOTICE:", joined_stdout)
                else:
                    self.assertNotIn("僅一方套用 Canonical 官方索引", diff_html)
                    self.assertNotIn("DIFF_CANONICAL_NOTICE:", joined_stdout)

        # 3) Full cmd_report() + JS Tab 5 verification across all 4 combinations
        with tempfile.TemporaryDirectory() as tmp:
            tar_ok = os.path.join(tmp, "osv.tar.xz")
            db_ok = os.path.join(tmp, "ok.sqlite")
            _build_osv_tar(
                tar_ok,
                {
                    "osv/cve/2026/UBUNTU-CVE-2026-1001.json": {
                        "id": "UBUNTU-CVE-2026-1001",
                        "upstream": ["CVE-2026-1001"],
                        "modified": "2026-12-26T00:00:00Z",
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "curl"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "8.5.0-2"}]}],
                        }],
                    }
                },
                compression="xz",
            )
            ubuntu_status.update(db_path=db_ok, from_tar=tar_ok)
            db_missing = os.path.join(tmp, "missing.sqlite")
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            def _gen_rep(folder: str, db_p: str, prev_src: str = "") -> tuple:
                rep_d = os.path.join(tmp, folder)
                _write_host(
                    rep_d,
                    "u24",
                    runtime={"target_uid": "uid-u24", "os_pretty": "Ubuntu 24.04.1 LTS"},
                    trivy_metadata={"OS": {"Family": "ubuntu", "Name": "24.04"}},
                    trivy_vulns=[{
                        "VulnerabilityID": "CVE-2026-1001",
                        "PkgName": "curl",
                        "InstalledVersion": "8.5.0-1",
                        "Severity": "HIGH",
                    }],
                )
                report_gen.cmd_report(rep_d, exc_path, prev_source=prev_src, today_str="2026-12-27", ubuntu_db=db_p)
                html_txt = Path(rep_d, "report.html").read_text(encoding="utf-8")
                sum_doc = json.loads(Path(rep_d, "summary.json").read_text(encoding="utf-8"))
                return rep_d, html_txt, sum_doc

            r_old_ok, _, s_old_ok = _gen_rep("old_ok", db_ok)
            r_old_miss, _, s_old_miss = _gen_rep("old_miss", db_missing)

            # Both have index -> NO warning
            _, h_both_ok, _ = _gen_rep("new_both_ok", db_ok, os.path.join(r_old_ok, "summary.json"))
            self.assertFalse(_extract_embedded_data(h_both_ok)["diff_canonical_mismatch"])
            js_both_ok = _run_report_js_probe(
                tmp, h_both_ok,
                "console.log(JSON.stringify({html: _els['diffBox'].innerHTML}));",
            )
            self.assertNotIn("僅一方套用 Canonical 官方索引", js_both_ok["html"])

            # Both missing -> NO warning
            _, h_both_miss, _ = _gen_rep("new_both_miss", db_missing, os.path.join(r_old_miss, "summary.json"))
            self.assertFalse(_extract_embedded_data(h_both_miss)["diff_canonical_mismatch"])
            js_both_miss = _run_report_js_probe(
                tmp, h_both_miss,
                "console.log(JSON.stringify({html: _els['diffBox'].innerHTML}));",
            )
            self.assertNotIn("僅一方套用 Canonical 官方索引", js_both_miss["html"])

            # Only new has -> WARNING
            _, h_new_only, _ = _gen_rep("new_only", db_ok, os.path.join(r_old_miss, "summary.json"))
            self.assertTrue(_extract_embedded_data(h_new_only)["diff_canonical_mismatch"])
            js_new_only = _run_report_js_probe(
                tmp, h_new_only,
                "console.log(JSON.stringify({html: _els['diffBox'].innerHTML}));",
            )
            self.assertIn("僅一方套用 Canonical 官方索引", js_new_only["html"])

            # 4) JS dynamic computeHostDiffs & renderDiffList across all 4 Canonical combinations
            for lbl, cur_s, prev_s, expect_w in [
                ("js_both_ok", s_old_ok, s_old_ok, False),
                ("js_both_miss", s_old_miss, s_old_miss, False),
                ("js_new_only", s_old_ok, s_old_miss, True),
                ("js_old_only", s_old_miss, s_old_ok, True),
            ]:
                js_probe = (
                    f"const curS = {json.dumps(cur_s, ensure_ascii=False)};\n"
                    f"const prevS = {json.dumps(prev_s, ensure_ascii=False)};\n"
                    "const d = computeHostDiffs(curS, prevS, '');\n"
                    "renderDiffList(d, '', false);\n"
                    "console.log(JSON.stringify({mismatch: d.canonical_index_mismatch, html: _els['diffBox'].innerHTML}));\n"
                )
                js_out = _run_report_js_probe(tmp, h_both_ok, js_probe)
                self.assertEqual(js_out["mismatch"], expect_w, msg=lbl)
                if expect_w:
                    self.assertIn("僅一方套用 Canonical 官方索引", js_out["html"], msg=lbl)
                else:
                    self.assertNotIn("僅一方套用 Canonical 官方索引", js_out["html"], msg=lbl)

            # Only old has -> WARNING
            _, h_old_only, _ = _gen_rep("old_only", db_missing, os.path.join(r_old_ok, "summary.json"))
            self.assertTrue(_extract_embedded_data(h_old_only)["diff_canonical_mismatch"])
            js_old_only = _run_report_js_probe(
                tmp, h_old_only,
                "console.log(JSON.stringify({html: _els['diffBox'].innerHTML}));",
            )
            self.assertIn("僅一方套用 Canonical 官方索引", js_old_only["html"])


class TestItem3AuthLockoutIsolationAndShortTokenWarning(unittest.TestCase):
    """Item 3: Logged-in session cookie is never blocked by IP lockout; <16 char custom token warns on non-loopback."""

    def test_valid_session_cookie_not_blocked_by_same_ip_lockout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ctx = web_console.ConsoleContext(
                root_dir=Path(tmp),
                bind="0.0.0.0",
                port=0,
                token=None,
            )
            rep_dir = Path(tmp) / "reports" / "20261227-120000"
            rep_dir.mkdir(parents=True, exist_ok=True)
            (rep_dir / "report.html").write_text("<html><body>OK</body></html>", encoding="utf-8")

            srv, t, port = _start_test_server(ctx)
            try:
                host_hdr = f"127.0.0.1:{port}"
                # User A logs in first and gets valid session cookie
                st, hdrs, _ = _raw_http_request(
                    "127.0.0.1", port, "POST", "/api/auth/login",
                    headers={"Host": host_hdr, "Content-Type": "application/json"},
                    body=json.dumps({"token": ctx.token}).encode("utf-8"),
                )
                self.assertEqual(st, 200)
                sid = _extract_cookie_value(hdrs.get("set-cookie", ""), web_console.COOKIE_NAME)
                self.assertTrue(bool(sid))

                # Attacker on the SAME IP triggers 5 failed logins -> IP locked
                bad_login = json.dumps({"token": "wrong-attempt-value"}).encode("utf-8")
                for _ in range(5):
                    st_fail, _, _ = _raw_http_request(
                        "127.0.0.1", port, "POST", "/api/auth/login",
                        headers={"Host": host_hdr, "Content-Type": "application/json"},
                        body=bad_login,
                    )
                    self.assertEqual(st_fail, 401)

                # Confirm new login attempt from this IP is now locked (429)
                st_lock, _, _ = _raw_http_request(
                    "127.0.0.1", port, "POST", "/api/auth/login",
                    headers={"Host": host_hdr, "Content-Type": "application/json"},
                    body=json.dumps({"token": ctx.token}).encode("utf-8"),
                )
                self.assertEqual(st_lock, 429)

                # Confirm invalid Bearer request is ALSO locked (429)
                st_bearer_lock, _, _ = _raw_http_request(
                    "127.0.0.1", port, "GET", "/api/reports",
                    headers={"Host": host_hdr, "Authorization": "Bearer wrong-attempt-value"},
                )
                self.assertEqual(st_bearer_lock, 429)

                # User A with valid session cookie MUST STILL SUCCEED on /api/* and /reports/* (never 429)
                st_api, _, _ = _raw_http_request(
                    "127.0.0.1", port, "GET", "/api/reports",
                    headers={"Host": host_hdr, "Cookie": f"{web_console.COOKIE_NAME}={sid}"},
                )
                self.assertEqual(st_api, 200)

                st_rep, _, body_rep = _raw_http_request(
                    "127.0.0.1", port, "GET", "/reports/20261227-120000/report.html",
                    headers={"Host": host_hdr, "Cookie": f"{web_console.COOKIE_NAME}={sid}"},
                )
                self.assertEqual(st_rep, 200)
                self.assertIn(b"OK", body_rep)

                # User A's session access must NOT unlock the IP for unauthenticated/attacker logins
                st_still_locked, _, _ = _raw_http_request(
                    "127.0.0.1", port, "POST", "/api/auth/login",
                    headers={"Host": host_hdr, "Content-Type": "application/json"},
                    body=bad_login,
                )
                self.assertEqual(st_still_locked, 429)

                # Invalid/tampered cookie on locked IP still gets 429
                st_bad_cookie, _, _ = _raw_http_request(
                    "127.0.0.1", port, "GET", "/api/reports",
                    headers={"Host": host_hdr, "Cookie": f"{web_console.COOKIE_NAME}=invalid-sid"},
                )
                self.assertEqual(st_bad_cookie, 429)
            finally:
                _stop_test_server(srv, t)

    def test_short_custom_token_warning_on_non_loopback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Non-loopback + custom token < 16 chars -> MUST warn
            ctx_short = web_console.ConsoleContext(
                root_dir=Path(tmp), bind="0.0.0.0", port=18473, token="short123",
            )
            banner_short = "\n".join(web_console.build_startup_banner(ctx_short))
            self.assertIn("短於 16 碼的自訂登入碼", banner_short)
            self.assertIn("建議至少 16 碼", banner_short)

            # Non-loopback + custom token >= 16 chars -> NO short-token warning
            ctx_long = web_console.ConsoleContext(
                root_dir=Path(tmp), bind="0.0.0.0", port=18473, token="customlongtoken1",
            )
            banner_long = "\n".join(web_console.build_startup_banner(ctx_long))
            self.assertNotIn("短於 16 碼的自訂登入碼", banner_long)

            # Loopback + short custom token -> NO non-loopback short-token warning
            ctx_lb = web_console.ConsoleContext(
                root_dir=Path(tmp), bind="127.0.0.1", port=18473, token="short123",
            )
            banner_lb = "\n".join(web_console.build_startup_banner(ctx_lb))
            self.assertNotIn("短於 16 碼的自訂登入碼", banner_lb)

        # Real subprocess startup via scanpack.sh web + env UCSS_WEB_TOKEN
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        free_port = s.getsockname()[1]
        s.close()

        with tempfile.TemporaryDirectory() as tmp:
            env = os.environ.copy()
            env["UCSS_WEB_TOKEN"] = "short123"
            proc = subprocess.Popen(
                [
                    "bash", SCANPACK_SH, "web",
                    "--bind", "0.0.0.0",
                    "--port", str(free_port),
                    "--root", tmp,
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                env=env,
            )
            try:
                lines = []
                deadline = time.monotonic() + 5.0
                assert proc.stdout is not None
                while time.monotonic() < deadline:
                    ln = proc.stdout.readline()
                    if not ln:
                        break
                    lines.append(ln.rstrip("\n"))
                    if ln.startswith("ACCESS_TOKEN="):
                        break
                joined = "\n".join(lines)
                self.assertIn("短於 16 碼的自訂登入碼", joined)
                self.assertIn("建議至少 16 碼", joined)
            finally:
                if proc.stdout is not None:
                    proc.stdout.close()
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()

        # Verify scanpack.sh menu_preview also contains short custom token warning
        scanpack_text = Path(PACK_DIR, "scanpack.sh").read_text(encoding="utf-8")
        self.assertIn("對外開放時使用短於 16 碼的自訂登入碼", scanpack_text)


class TestItem4EngineValidationAndPostCollectDefault(unittest.TestCase):
    """Item 4: Invalid engine names error everywhere (HTTP 400 / CLI non-zero); post-collect scan defaults to trivy,grype,osv."""

    def test_web_console_api_rejects_invalid_engines_with_400(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ctx = web_console.ConsoleContext(root_dir=Path(tmp), bind="127.0.0.1", port=0, token=None)
            srv, t, port = _start_test_server(ctx)
            try:
                host_hdr = f"127.0.0.1:{port}"
                # 1) /api/scan with typo engine
                for bad_eng in (["trivy", "trivvy"], "trivy,badeng", ["grype", ""]):
                    st, _, body = _raw_http_request(
                        "127.0.0.1", port, "POST", "/api/scan",
                        headers={"Host": host_hdr, "Content-Type": "application/json"},
                        body=json.dumps({"mode": "local", "engines": bad_eng}).encode("utf-8"),
                    )
                    self.assertEqual(st, 400, f"/api/scan must return 400 for {bad_eng!r}: {body!r}")
                    self.assertFalse(json.loads(body.decode("utf-8"))["ok"])

                # 2) /api/hosts/collect with typo engine
                st_c, _, body_c = _raw_http_request(
                    "127.0.0.1", port, "POST", "/api/hosts/collect",
                    headers={"Host": host_hdr, "Content-Type": "application/json"},
                    body=json.dumps({"auto_scan": True, "engines": ["trivy", "typo"]}).encode("utf-8"),
                )
                self.assertEqual(st_c, 400)
                self.assertFalse(json.loads(body_c.decode("utf-8"))["ok"])

                # 3) /api/tools/update with typo engine
                st_u, _, body_u = _raw_http_request(
                    "127.0.0.1", port, "POST", "/api/tools/update",
                    headers={"Host": host_hdr, "Content-Type": "application/json"},
                    body=json.dumps({"engines": ["osv", "osv-typo"]}).encode("utf-8"),
                )
                self.assertEqual(st_u, 400)
                self.assertFalse(json.loads(body_u.decode("utf-8"))["ok"])
            finally:
                _stop_test_server(srv, t)

    def test_web_console_collect_auto_scan_defaults_to_all_three_engines(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            col_dir = Path(tmp) / "collected" / "batch1"
            (col_dir / "host-a" / "etc").mkdir(parents=True, exist_ok=True)
            (col_dir / "host-a" / "etc" / "os-release").write_text('ID=rocky\nVERSION_ID="9.4"\n', encoding="utf-8")

            # Fake scanpack.sh that records exact CLI args for auto collect / auto scan
            inv_log = Path(tmp) / "invocations.log"
            fake_sh = Path(tmp) / "scanpack.sh"
            fake_sh.write_text(
                "#!/usr/bin/env bash\n"
                f"echo \"$*\" >> \"{inv_log}\"\n"
                "if [ \"$1\" = \"auto\" ] && [ \"$2\" = \"collect\" ]; then\n"
                f"  echo '{{\"out_dir\": \"{col_dir}\", \"success_count\": 1, \"failed_count\": 0, \"results\": []}}'\n"
                "  exit 0\n"
                "fi\n"
                "echo \"REPORT_DIR=/tmp/fake-rep\"\n"
                "exit 0\n",
                encoding="utf-8",
            )
            fake_sh.chmod(0o755)

            ctx = web_console.ConsoleContext(root_dir=Path(tmp), bind="127.0.0.1", port=0, token=None)
            srv, t, port = _start_test_server(ctx)
            try:
                host_hdr = f"127.0.0.1:{port}"
                st, _, body = _raw_http_request(
                    "127.0.0.1", port, "POST", "/api/hosts/collect",
                    headers={"Host": host_hdr, "Content-Type": "application/json"},
                    body=json.dumps({"auto_scan": True}).encode("utf-8"),
                )
                self.assertEqual(st, 202)
                job_id = json.loads(body.decode("utf-8"))["job"]["id"]
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    jst, _, jbody = _raw_http_request(
                        "127.0.0.1", port, "GET", f"/api/jobs/{job_id}",
                        headers={"Host": host_hdr},
                    )
                    jdoc = json.loads(jbody.decode("utf-8"))["job"]
                    if jdoc["status"] != "running":
                        break
                    time.sleep(0.05)
                logged = inv_log.read_text(encoding="utf-8")
                self.assertIn(f"auto scan collected {col_dir} trivy,grype,osv", logged)
            finally:
                _stop_test_server(srv, t)

    def test_scanpack_cli_and_menu_reject_invalid_engines_and_default_post_collect(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = {k: v for k, v in os.environ.items() if not k.startswith(("SCANPACK_", "UCSS_"))}
            for sub in ("bin", "cache", "reports", "exceptions", "work", "collected", "images", "inventory"):
                env_key = "SCANPACK_REPORT_ROOT" if sub == "reports" else (
                    "SCANPACK_EXC_DIR" if sub == "exceptions" else f"SCANPACK_{sub.upper()}_DIR"
                )
                env[env_key] = os.path.join(tmp, sub)
                os.makedirs(env[env_key], exist_ok=True)
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            for name in ("trivy", "syft", "grype", "osv-scanner"):
                p = os.path.join(env["SCANPACK_BIN_DIR"], name)
                Path(p).write_text("#!/usr/bin/env bash\n" + _FAKE_ENGINES[name] + "\nexit 0\n", encoding="utf-8")
                os.chmod(p, 0o755)
            col_src = os.path.join(tmp, "src")
            os.makedirs(os.path.join(col_src, "host-a", "etc"), exist_ok=True)
            Path(col_src, "host-a", "etc", "os-release").write_text('ID=rocky\nVERSION_ID="9.4"\n', encoding="utf-8")

            # 1) auto scan with invalid engine name -> non-zero + error + no report
            p1 = subprocess.run(
                ["bash", SCANPACK_SH, "auto", "scan", "collected", col_src, "trivy,trivvy"],
                capture_output=True, text=True, env=env,
            )
            self.assertNotEqual(p1.returncode, 0)
            self.assertIn("無效的掃描引擎", p1.stderr)
            self.assertEqual(os.listdir(env["SCANPACK_REPORT_ROOT"]), [])

            # 2) auto collect --scan with invalid engine name -> non-zero + error
            p2 = subprocess.run(
                ["bash", SCANPACK_SH, "auto", "collect", "--scan", "--engines", "trivy,badeng"],
                capture_output=True, text=True, env=env,
            )
            self.assertNotEqual(p2.returncode, 0)
            self.assertIn("無效的掃描引擎", p2.stderr)

            # 3) text menu_scan with typo -> non-zero + error + no report
            p3 = subprocess.run(
                ["bash", "-c", 'source "$1" && TUI="" && menu_scan', "bash", SCANPACK_SH],
                input=f"1\n{col_src}\ntrivy badeng\n",
                capture_output=True, text=True, env=env,
            )
            self.assertNotEqual(p3.returncode, 0)
            self.assertIn("無效的掃描引擎", p3.stderr)
            self.assertEqual(os.listdir(env["SCANPACK_REPORT_ROOT"]), [])

            # 4) auto collect --scan (without --engines) defaults to trivy,grype,osv (missing engines -> skipped)
            os.unlink(os.path.join(env["SCANPACK_BIN_DIR"], "trivy"))
            os.unlink(os.path.join(env["SCANPACK_BIN_DIR"], "osv-scanner"))
            stub_collect = (
                f'source "{SCANPACK_SH}"; '
                'python3() { '
                'if [[ "${1:-}" == */collector.py && "${2:-}" == collect ]]; then '
                f'echo \'{{"out_dir": "{col_src}", "success_count": 1, "failed_count": 0, "results": []}}\'; '
                'else command python3 "$@"; fi; '
                '}; '
            )
            # Run auto collect --scan via CLI logic with collector.py stubbed
            p4 = subprocess.run(
                [
                    "bash", "-c",
                    'export SCANPACK_LIB_ONLY=0; '
                    'python3() { '
                    'if [[ "${1:-}" == */collector.py && "${2:-}" == collect ]]; then '
                    f'echo \'{{"out_dir": "{col_src}", "success_count": 1, "failed_count": 0, "results": []}}\'; '
                    'else command python3 "$@"; fi; '
                    '}; export -f python3; '
                    'exec bash "$1" auto collect --json --scan',
                    "bash", SCANPACK_SH,
                ],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p4.returncode, 0, p4.stderr)
            reports = list(Path(env["SCANPACK_REPORT_ROOT"]).glob("*/report.html"))
            self.assertEqual(len(reports), 1)
            card = _extract_embedded_data(reports[0].read_text(encoding="utf-8"))["target_cards"][0]
            statuses = {e: v["status"] for e, v in card["engine_statuses"].items()}
            self.assertEqual(statuses, {"trivy": "skipped", "syft": "ok", "grype": "ok", "osv": "skipped"})

    def test_web_index_collect_eng_stays_all_three_by_default(self) -> None:
        html_text = Path(PACK_DIR, "web", "index.html").read_text(encoding="utf-8")
        m = re.search(r"function syncScanEngineCheckboxes\(tools\)\s*\{.*?\n    \}", html_text, re.DOTALL)
        self.assertIsNotNone(m)
        fn_body = m.group(0)
        # Must NOT uncheck or disable collectEng when tools are missing
        self.assertNotIn("collectEng", fn_body)
        # Default collectEng checkboxes are all checked in HTML
        self.assertEqual(len(re.findall(r'<input[^>]*name="collectEng"[^>]*checked', html_text)), 3)


class TestItem5TruncationNoticeAccuracy(unittest.TestCase):
    """Item 5: Never show '明細已截斷' when current filter subset is 100% embedded."""

    def test_over_3000_rows_hides_truncation_notice_on_complete_subsets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tar_path = os.path.join(tmp, "osv.tar.xz")
            db_path = os.path.join(tmp, "status.sqlite")
            osv_files = {}

            # host-big: 3 KEV (available), 30 non-KEV available, 20 pro, 3200 none -> 3253 rows
            # host-small: 10 none -> 10 rows (total = 3263 > 3000)
            big_trivy = []
            big_grype = []
            big_dpkg = []
            idx = 0

            def _add_vuln(pkg_prefix: str, st: str, sev: str, is_kev: bool, target_list_t: list, target_list_g: list, target_dpkg: list):
                nonlocal idx
                idx += 1
                cve = f"CVE-2026-{idx:05d}"
                pkg = f"{pkg_prefix}-{idx:04d}"
                target_dpkg.append(f"Package: {pkg}\nStatus: install ok installed\nVersion: 1.0-1\n")
                target_list_t.append({
                    "VulnerabilityID": cve,
                    "PkgName": pkg,
                    "InstalledVersion": "1.0-1",
                    "FixedVersion": "",
                    "Severity": sev,
                })
                if is_kev:
                    target_list_g.append({
                        "vulnerability": {
                            "id": cve,
                            "severity": sev.title(),
                            "knownExploited": [{"cve": cve}],
                        },
                        "artifact": {
                            "name": pkg,
                            "version": "1.0-1",
                            "type": "deb",
                            "purl": f"pkg:deb/ubuntu/{pkg}@1.0-1",
                        },
                    })
                if st == "available":
                    osv_files[f"osv/cve/2026/UBUNTU-{cve}.json"] = {
                        "id": f"UBUNTU-{cve}",
                        "upstream": [cve],
                        "modified": "2026-12-23T00:00:00Z",
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": pkg},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0-2"}]}],
                            "ecosystem_specific": {"availability": "No subscription required"},
                        }],
                    }
                elif st == "pro":
                    osv_files[f"osv/cve/2026/UBUNTU-{cve}.json"] = {
                        "id": f"UBUNTU-{cve}",
                        "upstream": [cve],
                        "modified": "2026-12-23T00:00:00Z",
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:Pro:24.04:LTS", "name": pkg},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0-2+esm1"}]}],
                            "ecosystem_specific": {"availability": "Available with Ubuntu Pro"},
                        }],
                    }
                elif st == "none":
                    osv_files[f"osv/cve/2026/UBUNTU-{cve}.json"] = {
                        "id": f"UBUNTU-{cve}",
                        "upstream": [cve],
                        "modified": "2026-12-23T00:00:00Z",
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": pkg},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
                        }],
                    }

            for _ in range(3):
                _add_vuln("kevpkg", "available", "CRITICAL", True, big_trivy, big_grype, big_dpkg)
            for _ in range(30):
                _add_vuln("availpkg", "available", "HIGH", False, big_trivy, big_grype, big_dpkg)
            for _ in range(20):
                _add_vuln("propkg", "pro", "HIGH", False, big_trivy, big_grype, big_dpkg)
            for _ in range(3200):
                _add_vuln("nonepkg", "none", "LOW", False, big_trivy, big_grype, big_dpkg)

            small_trivy = []
            small_dpkg = []
            for _ in range(10):
                _add_vuln("smallpkg", "none", "LOW", False, small_trivy, [], small_dpkg)

            _build_osv_tar(tar_path, osv_files, compression="xz")
            ubuntu_status.update(db_path=db_path, from_tar=tar_path)

            rep_dir = os.path.join(tmp, "20261227-150000")
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            for host_name, t_vulns, g_matches, dpkg_lines in [
                ("host-big", big_trivy, big_grype, big_dpkg),
                ("host-small", small_trivy, [], small_dpkg),
            ]:
                rootfs = os.path.join(tmp, "collected", host_name)
                os.makedirs(os.path.join(rootfs, "etc"), exist_ok=True)
                os.makedirs(os.path.join(rootfs, "var", "lib", "dpkg"), exist_ok=True)
                Path(rootfs, "etc", "os-release").write_text('ID=ubuntu\nVERSION_ID="24.04"\n', encoding="utf-8")
                Path(rootfs, "var", "lib", "dpkg", "status").write_text("\n".join(dpkg_lines) + "\n", encoding="utf-8")
                _write_host(
                    rep_dir,
                    host_name,
                    src=rootfs,
                    runtime={"target_uid": f"uid-{host_name}", "os_pretty": "Ubuntu 24.04.1 LTS"},
                    trivy_metadata={"OS": {"Family": "ubuntu", "Name": "24.04"}},
                    trivy_vulns=t_vulns,
                    grype_matches=g_matches,
                )

            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-27", ubuntu_db=db_path)
            html_text = Path(rep_dir, "report.html").read_text(encoding="utf-8")
            data = _extract_embedded_data(html_text)
            self.assertEqual(data["rows_total"], 3263)
            self.assertEqual(len(data["rows"]), 3000)

            probe = """
const cases = [
  { name: 'default_active', ffs: 'active', fkev: '', fx: false, fTarget: '', fSev: '' },
  { name: 'all_rows',       ffs: 'all',    fkev: '', fx: false, fTarget: '', fSev: '' },
  { name: 'none_status',    ffs: 'none',   fkev: '', fx: false, fTarget: '', fSev: '' },
  { name: 'kev_only',       ffs: 'active', fkev: 'yes', fx: false, fTarget: '', fSev: '' },
  { name: 'fixed_only',     ffs: 'active', fkev: '', fx: true,  fTarget: '', fSev: '' },
  { name: 'avail_only',     ffs: 'available', fkev: '', fx: false, fTarget: '', fSev: '' },
  { name: 'pro_only',       ffs: 'pro',    fkev: '', fx: false, fTarget: '', fSev: '' },
  { name: 'small_host',     ffs: 'active', fkev: '', fx: false, fTarget: 'host-small', fSev: '' },
  { name: 'critical_only',  ffs: 'active', fkev: '', fx: false, fTarget: '', fSev: 'CRITICAL' },
];
const out = {};
for (const c of cases) {
  _els['fFixStatus'].value = c.ffs;
  _els['fKev'].value = c.fkev;
  _els['fFixed'].checked = c.fx;
  _els['fTarget'].value = c.fTarget;
  _els['fSev'].value = c.fSev;
  renderTable();
  out[c.name] = {
    count: filtered.length,
    truncDisplay: _els['embedTruncNotice'].style.display,
    truncText: _els['embedTruncNotice'].textContent,
    rowCountText: _els['rowCount'].textContent,
  };
}
console.log(JSON.stringify(out));
"""
            res = _run_report_js_probe(tmp, html_text, probe)

            # Truncated views MUST show the truncation notice
            for truncated_case in ("default_active", "all_rows", "none_status"):
                self.assertEqual(res[truncated_case]["truncDisplay"], "", msg=truncated_case)
                self.assertIn("明細已截斷", res[truncated_case]["truncText"], msg=truncated_case)

            # Complete subsets MUST NOT show the truncation notice
            for complete_case, expected_cnt in [
                ("kev_only", 3),
                ("fixed_only", 53),
                ("avail_only", 33),
                ("pro_only", 20),
                ("small_host", 10),
                ("critical_only", 3),
            ]:
                self.assertEqual(res[complete_case]["count"], expected_cnt, msg=complete_case)
                self.assertEqual(res[complete_case]["truncDisplay"], "none", msg=complete_case)
                self.assertEqual(res[complete_case]["truncText"], "", msg=complete_case)
                self.assertNotIn("明細已截斷", res[complete_case]["rowCountText"], msg=complete_case)


if __name__ == "__main__":
    unittest.main()
