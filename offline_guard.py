#!/usr/bin/env python3
"""離線掃描用的攔截代理：只聽 127.0.0.1 隨機埠，一律回 403，只記目標主機、埠、時間。

用法：offline_guard.py <offline_guard.json> <port_file>
執行中寫出的紀錄 active=false；收到 TERM 正常結束時才寫 active=true。
"""
from __future__ import annotations

import json
import os
import re
import signal
import socketserver
import sys
import threading
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

TZ_TPE = timezone(timedelta(hours=8))
LOCK = threading.Lock()
BLOCKED: dict = {}


def write_log(path: str, active: bool) -> None:
    with LOCK:
        rows = [{"host": h, "port": p, **v} for (h, p), v in sorted(BLOCKED.items())]
        doc = {"active": active, "blocked": rows, "blocked_total": sum(r["count"] for r in rows)}
        with open(path + ".tmp", "w", encoding="utf-8") as f:
            json.dump(doc, f, ensure_ascii=False, indent=2)
        os.replace(path + ".tmp", path)


def parse_target(request_line: str) -> tuple:
    """回傳 (host, port)；路徑、查詢字串、帳密一律丟棄。"""
    try:
        method, target = request_line.split()[:2]
        u = urlsplit("//" + target if method.upper() == "CONNECT" else target)
        host = re.sub(r"[^A-Za-z0-9._:-]", "?", u.hostname or "")[:255]
        port = u.port or {"http": 80, "https": 443}.get(u.scheme, 0)
        return host or "unknown", port
    except ValueError:
        return "unknown", 0


class Handler(socketserver.StreamRequestHandler):
    timeout = 5

    def handle(self) -> None:
        try:
            line = self.rfile.readline(8192).decode("latin-1").strip()
            if not line:
                return
            key = parse_target(line)
            with LOCK:
                rec = BLOCKED.setdefault(key, {"count": 0, "first_at": ""})
                rec["count"] += 1
                rec["last_at"] = datetime.now(TZ_TPE).strftime("%Y-%m-%d %H:%M:%S")
                rec["first_at"] = rec["first_at"] or rec["last_at"]
            write_log(self.server.log_path, False)
            while self.rfile.readline(8192).strip():
                pass
            self.wfile.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        except OSError:
            pass


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True


def main(log_path: str, port_file: str) -> int:
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    parent = os.getppid()
    srv = Server(("127.0.0.1", 0), Handler)
    srv.log_path = log_path
    write_log(log_path, False)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
    with open(port_file + ".tmp", "w", encoding="utf-8") as f:
        f.write(str(srv.server_address[1]))
    os.replace(port_file + ".tmp", port_file)
    orphaned = False
    while not stop.wait(1):
        if os.getppid() != parent:  # 掃描程序被強制砍掉時自行結束
            orphaned = True
            break
    srv.shutdown()
    srv.server_close()
    write_log(log_path, not orphaned)
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("用法：offline_guard.py <offline_guard.json> <port_file>")
    sys.exit(main(sys.argv[1], sys.argv[2]))
