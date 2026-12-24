#!/usr/bin/env python3
"""Unit tests for Batch 5 (P2 security: Host validation, random session cookies, non-loopback hardening)."""
from __future__ import annotations

import http.client
from http.cookies import SimpleCookie
import io
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

PACK_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PACK_DIR not in sys.path:
    sys.path.insert(0, PACK_DIR)

import web_console  # noqa: E402


def _start_test_server(ctx: web_console.ConsoleContext) -> tuple[web_console.ConsoleHTTPServer, threading.Thread, int]:
    srv = web_console.ConsoleHTTPServer((ctx.bind, 0), web_console.ConsoleHandler, ctx)
    port = int(srv.server_address[1])
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, t, port


def _stop_test_server(srv: web_console.ConsoleHTTPServer, t: threading.Thread) -> None:
    srv.shutdown()
    srv.server_close()
    t.join(timeout=3)


def _raw_http_request(
    connect_host: str,
    port: int,
    method: str,
    path: str,
    headers: dict[str, str] | list[tuple[str, str]] | None = None,
    body: bytes | None = None,
    omit_host: bool = False,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection(connect_host, port, timeout=5)
    try:
        hdr_items = list(headers.items()) if isinstance(headers, dict) else list(headers or [])
        has_explicit_host = any(k.lower() == "host" for k, _ in hdr_items)
        conn.putrequest(method, path, skip_host=(omit_host or has_explicit_host), skip_accept_encoding=True)
        if body is not None and not any(k.lower() == "content-length" for k, _ in hdr_items):
            hdr_items.append(("Content-Length", str(len(body))))
        for k, v in hdr_items:
            conn.putheader(k, v)
        conn.endheaders(body)
        resp = conn.getresponse()
        resp_body = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, resp_body
    finally:
        conn.close()


def _extract_cookie_value(set_cookie_header: str, cookie_name: str) -> str:
    c = SimpleCookie()
    c.load(set_cookie_header)
    if cookie_name not in c:
        return ""
    return c[cookie_name].value


def _detect_non_loopback_ipv4() -> str | None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("10.254.254.254", 1))
        ip = sock.getsockname()[0]
        if ip and not web_console.is_loopback_host(ip):
            return ip
    except OSError:
        pass
    finally:
        sock.close()
    return None


class TestBatch5HostValidation(unittest.TestCase):
    def test_host_header_allowlist_and_rejection_across_methods(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ctx = web_console.ConsoleContext(
                root_dir=Path(tmp),
                bind="127.0.0.1",
                port=0,
                token=None,
                allowed_hosts=["Alpha.Local,beta.example", "10.20.30.40"],
            )
            srv, t, port = _start_test_server(ctx)
            try:
                # Spoofed Host rejected with 403 across GET, HEAD, POST, PUT, DELETE, OPTIONS
                for method, path, body in [
                    ("GET", "/health", None),
                    ("HEAD", "/health", None),
                    ("POST", "/api/auth/login", b"{}"),
                    ("PUT", "/api/hosts/demo", b"{}"),
                    ("DELETE", "/api/exceptions/0", None),
                    ("OPTIONS", "/health", None),
                ]:
                    hdrs = {"Host": f"evil.example.com:{port}"}
                    if body is not None:
                        hdrs["Content-Type"] = "application/json"
                    status, _, _ = _raw_http_request("127.0.0.1", port, method, path, headers=hdrs, body=body)
                    self.assertEqual(status, 403, f"{method} with evil Host must return 403")

                # Missing Host header -> 403
                status, _, _ = _raw_http_request("127.0.0.1", port, "GET", "/health", omit_host=True)
                self.assertEqual(status, 403)

                # Duplicate Host header -> 403
                status, _, _ = _raw_http_request(
                    "127.0.0.1",
                    port,
                    "GET",
                    "/health",
                    headers=[("Host", f"127.0.0.1:{port}"), ("Host", f"localhost:{port}")],
                    omit_host=True,
                )
                self.assertEqual(status, 403)

                # Malformed Host headers -> 403
                for bad_host in ("127.0.0.1:0", "127.0.0.1:99999", "127.0.0.1/path", "user@127.0.0.1"):
                    status, _, _ = _raw_http_request(
                        "127.0.0.1",
                        port,
                        "GET",
                        "/health",
                        headers={"Host": bad_host},
                    )
                    self.assertEqual(status, 403, f"Bad host {bad_host!r} should be 403")

                # Allowed hosts -> 200 (and 204 for OPTIONS)
                for good_host in (
                    f"127.0.0.1:{port}",
                    f"localhost:{port}",
                    f"LOCALHOST:{port}",
                    f"[::1]:{port}",
                    f"alpha.local:{port}",
                    f"BETA.EXAMPLE:{port}",
                    "10.20.30.40",
                    # Simulated ssh -L forwarded local port different from server port
                    "127.0.0.1:28473",
                ):
                    status, _, raw_body = _raw_http_request(
                        "127.0.0.1",
                        port,
                        "GET",
                        "/health",
                        headers={"Host": good_host},
                    )
                    self.assertEqual(status, 200, f"Allowed host {good_host!r} should return 200")
                    self.assertEqual(json.loads(raw_body.decode("utf-8")), {"ok": True})

                status, _, _ = _raw_http_request(
                    "127.0.0.1",
                    port,
                    "OPTIONS",
                    "/health",
                    headers={"Host": f"127.0.0.1:{port}"},
                )
                self.assertEqual(status, 204)
            finally:
                _stop_test_server(srv, t)

    def test_bind_all_accepts_getsockname_ip_and_ipv4_mapped_ipv6(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ctx = web_console.ConsoleContext(root_dir=Path(tmp), bind="0.0.0.0", port=0, token=None)
            srv, t, port = _start_test_server(ctx)
            try:
                # 127.0.0.1 against 0.0.0.0 works
                status, _, _ = _raw_http_request(
                    "127.0.0.1",
                    port,
                    "GET",
                    "/health",
                    headers={"Host": f"127.0.0.1:{port}"},
                )
                self.assertEqual(status, 200)

                # If host has a real non-loopback local IP, test connecting to it directly
                local_ip = _detect_non_loopback_ipv4()
                if local_ip:
                    status, _, _ = _raw_http_request(
                        local_ip,
                        port,
                        "GET",
                        "/health",
                        headers={"Host": f"{local_ip}:{port}"},
                    )
                    self.assertEqual(status, 200)

                # Evil Host against 0.0.0.0 is still rejected with 403
                status, _, _ = _raw_http_request(
                    "127.0.0.1",
                    port,
                    "GET",
                    "/health",
                    headers={"Host": f"evil.example.com:{port}"},
                )
                self.assertEqual(status, 403)
            finally:
                _stop_test_server(srv, t)

        # Direct handler verification for ::ffff:10.0.0.5 IPv4-mapped IPv6 getsockname()
        with tempfile.TemporaryDirectory() as tmp:
            ctx = web_console.ConsoleContext(root_dir=Path(tmp), bind="::", port=18473, token=None)

            class _FakeConn:
                def getsockname(self):
                    return ("::ffff:10.0.0.5", 18473, 0, 0)

                def settimeout(self, _t):
                    pass

            class _DummyServer:
                def __init__(self, c):
                    self.ctx = c

            handler = web_console.ConsoleHandler.__new__(web_console.ConsoleHandler)
            handler.server = _DummyServer(ctx)
            handler.connection = _FakeConn()
            handler.client_address = ("::ffff:10.0.0.99", 54321)
            handler.command = "GET"
            handler.wfile = io.BytesIO()
            handler.requestline = "GET /health HTTP/1.1"
            handler.request_version = "HTTP/1.1"
            handler.responses = web_console.ConsoleHandler.responses

            def _make_headers(host_val: str):
                from email.message import EmailMessage
                m = EmailMessage()
                m["Host"] = host_val
                return m

            sent_statuses: list[int] = []
            handler._send_json = lambda st, _payload, extra_headers=None: sent_statuses.append(int(st))

            handler.headers = _make_headers("10.0.0.5:18473")
            self.assertTrue(handler._check_host_header())
            self.assertEqual(sent_statuses, [])

            handler.headers = _make_headers("evil.example.com:18473")
            self.assertFalse(handler._check_host_header())
            self.assertEqual(sent_statuses, [403])


class TestBatch5SessionCookiesAndRateLimit(unittest.TestCase):
    def test_random_session_cookie_rejects_raw_token_and_logout_invalidates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ctx = web_console.ConsoleContext(root_dir=Path(tmp), bind="0.0.0.0", port=0, token=None)
            srv, t, port = _start_test_server(ctx)
            try:
                host_hdr = f"127.0.0.1:{port}"
                # Unauthenticated /api/reports -> 401
                status, _, _ = _raw_http_request("127.0.0.1", port, "GET", "/api/reports", headers={"Host": host_hdr})
                self.assertEqual(status, 401)

                # Stuffing raw access token directly into Cookie must be rejected (401)
                status, _, _ = _raw_http_request(
                    "127.0.0.1",
                    port,
                    "GET",
                    "/api/reports",
                    headers={"Host": host_hdr, "Cookie": f"{web_console.COOKIE_NAME}={ctx.token}"},
                )
                self.assertEqual(status, 401)

                # Login with valid token -> random session_id cookie (not equal to access token)
                login_body = json.dumps({"token": ctx.token}).encode("utf-8")
                status, resp_hdrs, _ = _raw_http_request(
                    "127.0.0.1",
                    port,
                    "POST",
                    "/api/auth/login",
                    headers={"Host": host_hdr, "Content-Type": "application/json"},
                    body=login_body,
                )
                self.assertEqual(status, 200)
                set_cookie = resp_hdrs.get("set-cookie", "")
                self.assertIn("HttpOnly", set_cookie)
                self.assertIn("SameSite=Strict", set_cookie)
                self.assertIn("Path=/", set_cookie)
                sid = _extract_cookie_value(set_cookie, web_console.COOKIE_NAME)
                self.assertGreaterEqual(len(sid), 32)
                self.assertNotEqual(sid, ctx.token)

                # Authenticated request with session cookie -> 200
                status, _, _ = _raw_http_request(
                    "127.0.0.1",
                    port,
                    "GET",
                    "/api/reports",
                    headers={"Host": host_hdr, "Cookie": f"{web_console.COOKIE_NAME}={sid}"},
                )
                self.assertEqual(status, 200)

                # Logout via /api/logout -> immediately invalidates session_id
                status, out_hdrs, _ = _raw_http_request(
                    "127.0.0.1",
                    port,
                    "POST",
                    "/api/logout",
                    headers={
                        "Host": host_hdr,
                        "Content-Type": "application/json",
                        "Cookie": f"{web_console.COOKIE_NAME}={sid}",
                    },
                    body=b"{}",
                )
                self.assertEqual(status, 200)
                self.assertIn("Max-Age=0", out_hdrs.get("set-cookie", ""))

                # Reusing old session cookie after logout -> 401
                status, _, _ = _raw_http_request(
                    "127.0.0.1",
                    port,
                    "GET",
                    "/api/reports",
                    headers={"Host": host_hdr, "Cookie": f"{web_console.COOKIE_NAME}={sid}"},
                )
                self.assertEqual(status, 401)
            finally:
                _stop_test_server(srv, t)

    def test_session_ttl_expiration_and_rate_limiter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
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
                login_body = json.dumps({"token": ctx.token}).encode("utf-8")
                status, resp_hdrs, _ = _raw_http_request(
                    "127.0.0.1",
                    port,
                    "POST",
                    "/api/auth/login",
                    headers={"Host": host_hdr, "Content-Type": "application/json"},
                    body=login_body,
                )
                self.assertEqual(status, 200)
                sid = _extract_cookie_value(resp_hdrs.get("set-cookie", ""), web_console.COOKIE_NAME)
                self.assertTrue(bool(sid))

                # Valid before TTL expires
                status, _, _ = _raw_http_request(
                    "127.0.0.1",
                    port,
                    "GET",
                    "/api/reports",
                    headers={"Host": host_hdr, "Cookie": f"{web_console.COOKIE_NAME}={sid}"},
                )
                self.assertEqual(status, 200)

                # Wait past TTL -> expired & rejected with 401
                time.sleep(0.25)
                status, _, _ = _raw_http_request(
                    "127.0.0.1",
                    port,
                    "GET",
                    "/api/reports",
                    headers={"Host": host_hdr, "Cookie": f"{web_console.COOKIE_NAME}={sid}"},
                )
                self.assertEqual(status, 401)
                self.assertFalse(ctx.sessions.validate_session(sid))

                # 5 failed logins -> 401, 6th attempt -> 429 lockout
                bad_body = json.dumps({"token": "wrong-attempt-value"}).encode("utf-8")
                for _ in range(5):
                    st, _, _ = _raw_http_request(
                        "127.0.0.1",
                        port,
                        "POST",
                        "/api/auth/login",
                        headers={"Host": host_hdr, "Content-Type": "application/json"},
                        body=bad_body,
                    )
                    self.assertEqual(st, 401)

                st, lock_hdrs, _ = _raw_http_request(
                    "127.0.0.1",
                    port,
                    "POST",
                    "/api/auth/login",
                    headers={"Host": host_hdr, "Content-Type": "application/json"},
                    body=login_body,
                )
                self.assertEqual(st, 429)
                self.assertIn("retry-after", lock_hdrs)
            finally:
                _stop_test_server(srv, t)


class TestBatch5NonLoopbackHardening(unittest.TestCase):
    def test_loopback_detection_and_token_lengths(self) -> None:
        for lb in ("127.0.0.1", "127.0.1.1", "localhost", "LOCALHOST", "::1", "[::1]", "::ffff:127.0.0.1"):
            self.assertTrue(web_console.is_loopback_host(lb), f"{lb!r} must be loopback")
            self.assertEqual(len(web_console.generate_access_token(lb)), 6)

        for non_lb in ("0.0.0.0", "::", "192.0.2.10", "10.0.0.5", "myhost.local", ""):
            self.assertFalse(web_console.is_loopback_host(non_lb), f"{non_lb!r} must NOT be loopback")
            tok = web_console.generate_access_token(non_lb)
            self.assertGreaterEqual(len(tok), 16)
            self.assertRegex(tok, r"^[a-z0-9]{16,}$")

        with tempfile.TemporaryDirectory() as tmp:
            # Loopback without explicit token keeps no-auth local mode
            ctx_lb = web_console.ConsoleContext(root_dir=Path(tmp), bind="127.0.0.1", port=18473, token=None)
            self.assertTrue(ctx_lb.loopback)
            self.assertFalse(ctx_lb.auth_required)
            banner_lb = "\n".join(web_console.build_startup_banner(ctx_lb))
            self.assertNotIn("HTTP 未加密，建議改用 SSH 通道", banner_lb)

            # Non-loopback bindings (0.0.0.0 and 192.0.2.10) enforce >= 16-char token + warning
            for bind_addr in ("0.0.0.0", "192.0.2.10"):
                ctx_ext = web_console.ConsoleContext(root_dir=Path(tmp), bind=bind_addr, port=18473, token=None)
                self.assertFalse(ctx_ext.loopback)
                self.assertTrue(ctx_ext.auth_required)
                self.assertGreaterEqual(len(ctx_ext.token), 16)
                self.assertRegex(ctx_ext.token, r"^[a-z0-9]{16,}$")
                banner_ext = "\n".join(web_console.build_startup_banner(ctx_ext))
                self.assertIn("HTTP 未加密，建議改用 SSH 通道", banner_ext)

    def test_cli_startup_banner_and_frontend_input_compatibility(self) -> None:
        # Pick an ephemeral free port >= 1024 for real CLI process startup
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        free_port = s.getsockname()[1]
        s.close()

        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.Popen(
                [
                    sys.executable,
                    os.path.join(PACK_DIR, "web_console.py"),
                    "--bind",
                    "0.0.0.0",
                    "--port",
                    str(free_port),
                    "--root",
                    tmp,
                    "--allowed-host",
                    "node-a.local,node-b.local",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            try:
                lines: list[str] = []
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
                self.assertIn("HTTP 未加密，建議改用 SSH 通道", joined)
                tok_line = next((x for x in lines if x.startswith("ACCESS_TOKEN=")), "")
                self.assertTrue(tok_line)
                tok_val = tok_line.split("=", 1)[1].strip()
                self.assertGreaterEqual(len(tok_val), 16)
            finally:
                if proc.stdout is not None:
                    proc.stdout.close()
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()

        # Verify scanpack.sh includes the non-loopback HTTP unencrypted warning
        scanpack_text = Path(PACK_DIR, "scanpack.sh").read_text(encoding="utf-8")
        self.assertIn("HTTP 未加密，建議改用 SSH 通道", scanpack_text)

        # Verify web/index.html login input does not truncate >= 16 char tokens
        index_text = Path(PACK_DIR, "web", "index.html").read_text(encoding="utf-8")
        m = re.search(r'<input\s+[^>]*id="loginTokenInput"[^>]*>', index_text)
        self.assertIsNotNone(m)
        input_tag = m.group(0)
        ml = re.search(r'maxlength="(\d+)"', input_tag)
        if ml:
            self.assertGreaterEqual(int(ml.group(1)), 64)


_FAKE_ENGINES = {
    "trivy": (
        'out=""; while [ "$#" -gt 0 ]; do if [ "$1" = "--output" ]; then out="$2"; fi; shift; done\n'
        'if [ -n "$out" ]; then echo \'{"SchemaVersion":2,"ArtifactName":"fake","Results":[]}\' > "$out"; fi'
    ),
    "syft": (
        'for a in "$@"; do case "$a" in cyclonedx-json=*) '
        'echo \'{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}\' > "${a#cyclonedx-json=}";; esac; done'
    ),
    "grype": (
        'out=""; while [ "$#" -gt 0 ]; do if [ "$1" = "--file" ]; then out="$2"; fi; shift; done\n'
        'if [ -n "$out" ]; then echo \'{"matches":[],"descriptor":{}}\' > "$out"; fi'
    ),
    "osv-scanner": (
        'out=""; while [ "$#" -gt 0 ]; do if [ "$1" = "--output-file" ]; then out="$2"; fi; shift; done\n'
        'if [ -n "$out" ]; then echo \'{"results":[]}\' > "$out"; fi'
    ),
}


class TestSelectedButMissingEngines(unittest.TestCase):
    """A selected engine whose binary is missing must be recorded as skipped, not not_selected."""

    def _setup(self, tmp: str, installed: tuple) -> dict:
        env = {k: v for k, v in os.environ.items() if not k.startswith(("SCANPACK_", "UCSS_"))}
        for sub in ("bin", "cache", "reports", "exceptions", "work", "collected", "images", "inventory"):
            env_key = "SCANPACK_REPORT_ROOT" if sub == "reports" else (
                "SCANPACK_EXC_DIR" if sub == "exceptions" else f"SCANPACK_{sub.upper()}_DIR")
            env[env_key] = os.path.join(tmp, sub)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        os.makedirs(env["SCANPACK_BIN_DIR"])
        for name in installed:
            path = os.path.join(env["SCANPACK_BIN_DIR"], name)
            with open(path, "w", encoding="utf-8") as f:
                f.write("#!/usr/bin/env bash\n" + _FAKE_ENGINES[name] + "\nexit 0\n")
            os.chmod(path, 0o755)
        etc = os.path.join(tmp, "src", "host-a", "etc")
        os.makedirs(etc)
        with open(os.path.join(etc, "os-release"), "w", encoding="utf-8") as f:
            f.write('ID=rocky\nVERSION_ID="9.4"\nPRETTY_NAME="Rocky Linux 9.4"\n')
        Path(tmp, "image.tar").write_bytes(b"")
        return env

    def _result(self, env: dict) -> tuple:
        reports = list(Path(env["SCANPACK_REPORT_ROOT"]).glob("*/report.html"))
        self.assertEqual(len(reports), 1)
        m = re.search(r"const DATA = (\{.*?\});\s*\n", reports[0].read_text(encoding="utf-8"))
        card = json.loads(m.group(1).replace("<\\/", "</"))["target_cards"][0]
        return {e: v["status"] for e, v in card["engine_statuses"].items()}, card

    def _auto_scan(self, installed: tuple, engines: str, mode: str = "collected") -> tuple:
        with tempfile.TemporaryDirectory() as tmp:
            env = self._setup(tmp, installed)
            path = {"collected": os.path.join(tmp, "src"), "tar": os.path.join(tmp, "image.tar"), "local": "/"}[mode]
            proc = subprocess.run(
                ["bash", os.path.join(PACK_DIR, "scanpack.sh"), "auto", "scan", mode, path, engines],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            status, card = self._result(env)
            for e, st in status.items():
                if card["engine_statuses"][e]["reason"] == "binary_missing":
                    self.assertIn(f"/{e} 執行檔不存在", proc.stderr)
            return status, card

    def test_missing_trivy_is_skipped_in_every_mode(self):
        for mode in ("collected", "tar", "local"):
            with self.subTest(mode=mode):
                status, card = self._auto_scan(("syft", "grype", "osv-scanner"), "trivy,grype,osv", mode)
                self.assertEqual(status["trivy"], "skipped")
                self.assertEqual(card["engine_statuses"]["trivy"]["reason"], "binary_missing")
                self.assertNotEqual(card["level"], "ok")
                self.assertTrue(card["scan_incomplete"])

    def test_missing_grype_is_skipped_and_kev_unchecked(self):
        status, card = self._auto_scan(("trivy", "syft", "osv-scanner"), "trivy,grype,osv")
        self.assertEqual(status["grype"], "skipped")
        self.assertEqual(card["engine_statuses"]["grype"]["reason"], "binary_missing")
        self.assertNotEqual(card["level"], "ok")
        self.assertFalse(card["kev_checked"])

    def test_unselected_engines_do_not_affect_lamp(self):
        status, card = self._auto_scan(("syft", "osv-scanner"), "osv")
        self.assertEqual(status, {"trivy": "not_selected", "syft": "ok", "grype": "not_selected", "osv": "ok"})
        self.assertEqual(card["level"], "ok")

    def test_no_selected_engine_installed_errors_without_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = self._setup(tmp, ())
            proc = subprocess.run(
                ["bash", os.path.join(PACK_DIR, "scanpack.sh"), "auto", "scan", "collected",
                 os.path.join(tmp, "src"), "trivy,grype,osv"],
                capture_output=True, text=True, env=env,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("找不到任何已安裝的掃描工具", proc.stderr)
            self.assertEqual(os.listdir(env["SCANPACK_REPORT_ROOT"]), [])

    def test_text_menu_keeps_a_selected_but_missing_engine(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = self._setup(tmp, ("syft", "grype"))
            env["SCANPACK_LIB_ONLY"] = "1"
            proc = subprocess.run(
                ["bash", "-c", 'source "$1" && TUI="" && menu_scan', "bash", os.path.join(PACK_DIR, "scanpack.sh")],
                input=f"1\n{os.path.join(tmp, 'src')}\ntrivy grype\n1\n",
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            status, card = self._result(env)
            self.assertEqual(status["trivy"], "skipped")
            self.assertEqual(status["osv"], "not_selected")
            self.assertNotEqual(card["level"], "ok")

    def test_scan_after_collection_treats_all_three_engines_as_selected(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = self._setup(tmp, ("syft", "grype"))
            env["SCANPACK_LIB_ONLY"] = "1"
            env["FAKE_COLLECT_JSON"] = json.dumps(
                {"success_count": 1, "failed_count": 0, "out_dir": os.path.join(tmp, "src"), "results": []})
            # Stub only the SSH collection; every other python3 call runs for real.
            stub = (
                'python3() { if [[ "${1:-}" == */collector.py && "${2:-}" == collect ]]; '
                'then printf "%s" "$FAKE_COLLECT_JSON"; else command python3 "$@"; fi; }'
            )
            proc = subprocess.run(
                ["bash", "-c", f'source "$1" && TUI="" && {stub} && menu_inventory', "bash",
                 os.path.join(PACK_DIR, "scanpack.sh")],
                input="6\n\ny\n0\n", capture_output=True, text=True, env=env,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            status, card = self._result(env)
            self.assertEqual(status, {"trivy": "skipped", "syft": "ok", "grype": "ok", "osv": "skipped"})
            self.assertNotEqual(card["level"], "ok")


if __name__ == "__main__":
    unittest.main()
