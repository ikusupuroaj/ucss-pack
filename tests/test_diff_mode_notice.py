#!/usr/bin/env python3
"""Unit tests for Commit 3: online-vs-offline diff warning & same-mode default baseline preference."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
PACK_DIR = os.path.dirname(TESTS_DIR)

if PACK_DIR not in sys.path:
    sys.path.insert(0, PACK_DIR)
if TESTS_DIR not in sys.path:
    sys.path.insert(0, TESTS_DIR)

import report_gen  # noqa: E402
import web_console  # noqa: E402
from test_batch3 import (  # noqa: E402
    _extract_embedded_data,
    _extract_script_block,
    _run_report_js_probe,
    _write_host,
)


from typing import Optional


def _make_min_summary(
    rep_dir: str,
    gen_at: str,
    scan_mode: Optional[str] = "online",
    target: str = "u24",
    uid: str = "uid-u24",
    cves: Optional[list] = None,
) -> dict:
    cves = cves if cves is not None else ["CVE-2026-1001"]
    active_keys = [f"{target}|{cid}|deb|curl" for cid in cves]
    key_meta = {
        k: {
            "target": target,
            "id": k.split("|")[1],
            "package": "curl",
            "pkg_key": "curl",
            "severity": "HIGH",
            "fixed": True,
            "fixed_version": "8.5.0-2",
            "fix_status": "available",
            "engines": ["trivy"],
        }
        for k in active_keys
    }
    doc = {
        "schema_version": report_gen.SCHEMA_VERSION,
        "generated_at": gen_at,
        "report_dir": rep_dir,
        "db_metadata": {"ubuntu": {"present": True, "status": "ok", "freshness": "ok", "updated_date": "2026-12-26"}},
        "targets": [target],
        "target_meta": {target: {"target_uid": uid, "kind": "host-collected", "image_id": ""}},
        "active_keys": active_keys,
        "excepted_keys": [],
        "key_meta": key_meta,
        "excepted_meta": {},
        "packages": {target: {"curl": "8.5.0-1"}},
    }
    if scan_mode is not None:
        doc["scan_mode"] = scan_mode
    return doc


class TestDiffModeNoticeAndBaselinePreference(unittest.TestCase):
    def test_build_scan_mode_diff_notice_helper(self) -> None:
        msg_off_on = report_gen.build_scan_mode_diff_notice({"scan_mode": "offline"}, {"scan_mode": "online"})
        self.assertIn("本次為離線掃描", msg_off_on)
        self.assertIn("基準為線上掃描", msg_off_on)
        self.assertIn("資料來源與快照時間不同", msg_off_on)

        msg_on_off = report_gen.build_scan_mode_diff_notice({"scan_mode": " Online "}, {"scan_mode": "OFFLINE"})
        self.assertIn("本次為線上掃描", msg_on_off)
        self.assertIn("基準為離線掃描", msg_on_off)

        self.assertEqual(report_gen.build_scan_mode_diff_notice({"scan_mode": "online"}, {"scan_mode": "online"}), "")
        self.assertEqual(report_gen.build_scan_mode_diff_notice({"scan_mode": "offline"}, {"scan_mode": "offline"}), "")
        self.assertEqual(report_gen.build_scan_mode_diff_notice({}, {"scan_mode": "online"}), "")
        self.assertEqual(report_gen.build_scan_mode_diff_notice({"scan_mode": "offline"}, {"scan_mode": ""}), "")
        self.assertEqual(report_gen.build_scan_mode_diff_notice({"scan_mode": "offline"}, {"scan_mode": "unknown"}), "")

    def test_cmd_diff_outputs_notice_only_on_mode_mismatch(self) -> None:
        scenarios = [
            ("offline_vs_online", "online", "offline", True, "本次為離線掃描、基準為線上掃描"),
            ("online_vs_offline", "offline", "online", True, "本次為線上掃描、基準為離線掃描"),
            ("online_vs_online", "online", "online", False, ""),
            ("offline_vs_offline", "offline", "offline", False, ""),
            ("missing_base_mode", None, "offline", False, ""),
            ("missing_new_mode", "online", "", False, ""),
        ]
        for name, base_mode, new_mode, expect_notice, expected_substr in scenarios:
            with self.subTest(scenario=name), tempfile.TemporaryDirectory() as tmp:
                base_doc = _make_min_summary("20261226-100000", "2026-12-26 10:00:00 CST (+0800)", scan_mode=base_mode)
                new_doc = _make_min_summary("20261227-100000", "2026-12-27 10:00:00 CST (+0800)", scan_mode=new_mode)
                base_path = os.path.join(tmp, "base.json")
                new_path = os.path.join(tmp, "new.json")
                out_dir = os.path.join(tmp, "diff_out")
                with open(base_path, "w", encoding="utf-8") as f:
                    json.dump(base_doc, f, ensure_ascii=False)
                with open(new_path, "w", encoding="utf-8") as f:
                    json.dump(new_doc, f, ensure_ascii=False)

                stdout_buf = []
                with mock.patch("builtins.print", side_effect=lambda *a, **kw: stdout_buf.append(" ".join(str(x) for x in a))):
                    report_gen.cmd_diff(base_path, new_path, out_dir)

                diff_html = Path(out_dir, "diff.html").read_text(encoding="utf-8")
                joined_stdout = "\n".join(stdout_buf)
                if expect_notice:
                    self.assertIn(expected_substr, diff_html)
                    self.assertIn("DIFF_MODE_NOTICE:", joined_stdout)
                    self.assertIn(expected_substr, joined_stdout)
                else:
                    self.assertNotIn("資料來源與快照時間不同", diff_html)
                    self.assertNotIn("DIFF_MODE_NOTICE:", joined_stdout)

    def test_cmd_report_prefers_same_mode_baseline_and_warns_on_fallback_and_js(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            exc_path = os.path.join(tmp, "exceptions.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)
            missing_db = os.path.join(tmp, "missing.sqlite")

            # Scenario A: history has [offline_old, online_newer]; new offline_cur must pick offline_old
            reports_a = os.path.join(tmp, "reports_a")
            off_old = os.path.join(reports_a, "20261226-100000")
            on_newer = os.path.join(reports_a, "20261227-100000")
            off_cur = os.path.join(reports_a, "20261228-100000")

            _write_host(
                off_old,
                "u24",
                runtime={"target_uid": "uid-u24", "os_pretty": "Ubuntu 24.04.1 LTS"},
                trivy_vulns=[{"VulnerabilityID": "CVE-2026-1001", "PkgName": "curl", "InstalledVersion": "8.5.0-1", "Severity": "HIGH"}],
            )
            with mock.patch.dict(os.environ, {"UCSS_OFFLINE": "1"}):
                with mock.patch.object(report_gen, "now_tpe", return_value="2026-12-26 10:00:00 CST (+0800)"):
                    report_gen.cmd_report(off_old, exc_path, prev_source=reports_a, today_str="2026-12-26", ubuntu_db=missing_db)

            _write_host(
                on_newer,
                "u24",
                runtime={"target_uid": "uid-u24", "os_pretty": "Ubuntu 24.04.1 LTS"},
                trivy_vulns=[
                    {"VulnerabilityID": "CVE-2026-1001", "PkgName": "curl", "InstalledVersion": "8.5.0-1", "Severity": "HIGH"},
                    {"VulnerabilityID": "CVE-2026-2002", "PkgName": "openssl", "InstalledVersion": "3.0.2-1", "Severity": "CRITICAL"},
                ],
            )
            with mock.patch.dict(os.environ, {"UCSS_OFFLINE": ""}):
                with mock.patch.object(report_gen, "now_tpe", return_value="2026-12-27 10:00:00 CST (+0800)"):
                    report_gen.cmd_report(on_newer, exc_path, prev_source=reports_a, today_str="2026-12-27", ubuntu_db=missing_db)

            _write_host(
                off_cur,
                "u24",
                runtime={"target_uid": "uid-u24", "os_pretty": "Ubuntu 24.04.1 LTS"},
                trivy_vulns=[
                    {"VulnerabilityID": "CVE-2026-1001", "PkgName": "curl", "InstalledVersion": "8.5.0-1", "Severity": "HIGH"},
                    {"VulnerabilityID": "CVE-2026-3003", "PkgName": "bash", "InstalledVersion": "5.2-1", "Severity": "MEDIUM"},
                ],
            )
            with mock.patch.dict(os.environ, {"UCSS_OFFLINE": "1"}):
                with mock.patch.object(report_gen, "now_tpe", return_value="2026-12-28 10:00:00 CST (+0800)"):
                    report_gen.cmd_report(off_cur, exc_path, prev_source=reports_a, today_str="2026-12-28", ubuntu_db=missing_db)

            html_off_cur = Path(off_cur, "report.html").read_text(encoding="utf-8")
            data_off_cur = _extract_embedded_data(html_off_cur)
            self.assertEqual(len(data_off_cur["host_diffs"]), 1)
            self.assertEqual(data_off_cur["host_diffs"][0]["base_dir"], "20261226-100000")
            self.assertFalse(data_off_cur["diff_mode_mismatch"])
            self.assertEqual(data_off_cur["diff_mode_mismatch_message"], "")

            # Default JS view must not display mode mismatch notice
            js_default_same = _run_report_js_probe(
                tmp,
                html_off_cur,
                "console.log(JSON.stringify({html: _els['diffBox'].innerHTML}));",
            )
            self.assertNotIn("資料來源與快照時間不同", js_default_same["html"])

            # Verify index.json includes scan_mode for all reports
            idx_data = json.loads(Path(reports_a, "index.json").read_text(encoding="utf-8"))
            modes_by_dir = {item["dir"]: item.get("scan_mode") for item in idx_data}
            self.assertEqual(modes_by_dir.get("20261226-100000"), "offline")
            self.assertEqual(modes_by_dir.get("20261227-100000"), "online")
            self.assertEqual(modes_by_dir.get("20261228-100000"), "offline")

            # Verify JS computeHostDiffs & renderDiffList dynamically warn when manually switching to online_newer
            sum_off_cur = json.loads(Path(off_cur, "summary.json").read_text(encoding="utf-8"))
            sum_on_newer = json.loads(Path(on_newer, "summary.json").read_text(encoding="utf-8"))
            sum_off_old = json.loads(Path(off_old, "summary.json").read_text(encoding="utf-8"))

            for lbl, cur_doc, prev_doc, expect_warn, expect_substr in [
                ("js_off_vs_on", sum_off_cur, sum_on_newer, True, "本次為離線掃描、基準為線上掃描"),
                ("js_on_vs_off", sum_on_newer, sum_off_cur, True, "本次為線上掃描、基準為離線掃描"),
                ("js_off_vs_off", sum_off_cur, sum_off_old, False, ""),
            ]:
                js_probe = (
                    f"const curS = {json.dumps(cur_doc, ensure_ascii=False)};\n"
                    f"const prevS = {json.dumps(prev_doc, ensure_ascii=False)};\n"
                    "const d = computeHostDiffs(curS, prevS, '');\n"
                    "renderDiffList(d, '', false);\n"
                    "console.log(JSON.stringify({mismatch: d.mode_mismatch, msg: d.mode_mismatch_message, html: _els['diffBox'].innerHTML}));\n"
                )
                js_out = _run_report_js_probe(tmp, html_off_cur, js_probe)
                self.assertEqual(js_out["mismatch"], expect_warn, msg=lbl)
                if expect_warn:
                    self.assertIn(expect_substr, js_out["msg"], msg=lbl)
                    self.assertIn(expect_substr, js_out["html"], msg=lbl)
                else:
                    self.assertEqual(js_out["msg"], "", msg=lbl)
                    self.assertNotIn("資料來源與快照時間不同", js_out["html"], msg=lbl)

            # Verify Tab 5 diffSelect dropdown labels include [線上]/[離線]
            script_src = _extract_script_block(html_off_cur)
            self.assertIn("[離線]", script_src)
            self.assertIn("[線上]", script_src)

            # Scenario B: history has ONLY [online_only]; new offline_cur falls back and warns
            reports_b = os.path.join(tmp, "reports_b")
            on_only = os.path.join(reports_b, "20261227-100000")
            off_cur_b = os.path.join(reports_b, "20261228-100000")

            _write_host(
                on_only,
                "u24",
                runtime={"target_uid": "uid-u24", "os_pretty": "Ubuntu 24.04.1 LTS"},
                trivy_vulns=[{"VulnerabilityID": "CVE-2026-1001", "PkgName": "curl", "InstalledVersion": "8.5.0-1", "Severity": "HIGH"}],
            )
            with mock.patch.dict(os.environ, {"UCSS_OFFLINE": ""}):
                with mock.patch.object(report_gen, "now_tpe", return_value="2026-12-27 10:00:00 CST (+0800)"):
                    report_gen.cmd_report(on_only, exc_path, prev_source=reports_b, today_str="2026-12-27", ubuntu_db=missing_db)

            _write_host(
                off_cur_b,
                "u24",
                runtime={"target_uid": "uid-u24", "os_pretty": "Ubuntu 24.04.1 LTS"},
                trivy_vulns=[{"VulnerabilityID": "CVE-2026-1001", "PkgName": "curl", "InstalledVersion": "8.5.0-1", "Severity": "HIGH"}],
            )
            with mock.patch.dict(os.environ, {"UCSS_OFFLINE": "1"}):
                with mock.patch.object(report_gen, "now_tpe", return_value="2026-12-28 10:00:00 CST (+0800)"):
                    report_gen.cmd_report(off_cur_b, exc_path, prev_source=reports_b, today_str="2026-12-28", ubuntu_db=missing_db)

            html_off_b = Path(off_cur_b, "report.html").read_text(encoding="utf-8")
            data_off_b = _extract_embedded_data(html_off_b)
            self.assertEqual(len(data_off_b["host_diffs"]), 1)
            self.assertEqual(data_off_b["host_diffs"][0]["base_dir"], "20261227-100000")
            self.assertTrue(data_off_b["diff_mode_mismatch"])
            self.assertIn("本次為離線掃描、基準為線上掃描", data_off_b["diff_mode_mismatch_message"])

            js_default_fb = _run_report_js_probe(
                tmp,
                html_off_b,
                "console.log(JSON.stringify({html: _els['diffBox'].innerHTML}));",
            )
            self.assertIn("本次為離線掃描、基準為線上掃描", js_default_fb["html"])

    def test_web_console_list_reports_preserves_and_enriches_scan_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rep_off = root / "reports" / "20261226-100000"
            rep_on = root / "reports" / "20261227-100000"
            rep_off.mkdir(parents=True, exist_ok=True)
            rep_on.mkdir(parents=True, exist_ok=True)
            (rep_off / "summary.json").write_text(
                json.dumps(_make_min_summary("20261226-100000", "2026-12-26 10:00:00 CST (+0800)", scan_mode="offline")),
                encoding="utf-8",
            )
            (rep_on / "summary.json").write_text(
                json.dumps(_make_min_summary("20261227-100000", "2026-12-27 10:00:00 CST (+0800)", scan_mode="online")),
                encoding="utf-8",
            )
            # Simulate an index.json entry missing scan_mode
            (root / "reports" / "index.json").write_text(
                json.dumps([
                    {"dir": "20261227-100000", "generated_at": "2026-12-27 10:00:00 CST (+0800)"},
                    {"dir": "20261226-100000", "generated_at": "2026-12-26 10:00:00 CST (+0800)"},
                ]),
                encoding="utf-8",
            )
            ctx = web_console.ConsoleContext(root_dir=root, bind="127.0.0.1", port=0, token=None)
            items = ctx.list_reports()
            by_dir = {x["dir"]: x for x in items}
            self.assertEqual(by_dir["20261226-100000"]["scan_mode"], "offline")
            self.assertEqual(by_dir["20261227-100000"]["scan_mode"], "online")

            web_html = Path(PACK_DIR, "web", "index.html").read_text(encoding="utf-8")
            self.assertIn("[離線]", web_html)
            self.assertIn("[線上]", web_html)


if __name__ == "__main__":
    unittest.main()
