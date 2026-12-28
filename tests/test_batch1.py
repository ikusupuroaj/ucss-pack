#!/usr/bin/env python3
"""Unit tests for Batch 1: P1-2 (engine status/failures), P1-3 (exception expiry/status/coverage)."""
import csv
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
PACK_DIR = os.path.dirname(TESTS_DIR)
FIXTURES_DIR = os.path.join(TESTS_DIR, "fixtures")
SCANPACK_SH = os.path.join(PACK_DIR, "scanpack.sh")

if PACK_DIR not in sys.path:
    sys.path.insert(0, PACK_DIR)

import report_gen  # noqa: E402
import ubuntu_status  # noqa: E402


def _extract_embedded_data(html_text: str) -> dict:
    m = re.search(r"const DATA = (\{.*?\});\n", html_text, re.DOTALL)
    if not m:
        raise AssertionError("Could not find embedded const DATA in report.html")
    raw_json = m.group(1).replace("<\\/", "</")
    return json.loads(raw_json)


def _extract_script_block(html_text: str) -> str:
    m = re.search(r"<script>\n(.*?)\n</script>", html_text, re.DOTALL)
    if not m:
        raise AssertionError("Could not find <script> block in report.html")
    return m.group(1)


class TestBatch1ExceptionsP13(unittest.TestCase):
    """Acceptance #9 and #17: exception expiry, date validation, in_triage, and partial package rules."""

    def test_validate_expiry_date(self):
        today = "2026-12-23"
        self.assertEqual(report_gen.validate_expiry_date("", today)[0], "valid")
        self.assertEqual(report_gen.validate_expiry_date(None, today)[0], "valid")
        self.assertEqual(report_gen.validate_expiry_date("2026-12-23", today)[0], "valid")
        self.assertEqual(report_gen.validate_expiry_date("2027-01-01", today)[0], "valid")
        self.assertEqual(report_gen.validate_expiry_date("2026-12-22", today)[0], "expired")
        self.assertEqual(report_gen.validate_expiry_date("2026-02-30", today)[0], "invalid_date")
        self.assertEqual(report_gen.validate_expiry_date("2026/12/31", today)[0], "invalid_date")
        self.assertEqual(report_gen.validate_expiry_date("2026-2-3", today)[0], "invalid_date")
        self.assertEqual(report_gen.validate_expiry_date("bad-date", today)[0], "invalid_date")

    def test_acceptance_9_expiry_and_in_triage_in_cmd_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            rep_dir = os.path.join(tmp, "20261223-120000")
            shutil.copytree(os.path.join(FIXTURES_DIR, "raw"), os.path.join(rep_dir, "raw"))
            shutil.copyfile(os.path.join(FIXTURES_DIR, "targets.json"), os.path.join(rep_dir, "targets.json"))
            exc_path = os.path.join(tmp, "ignore.json")
            shutil.copyfile(os.path.join(FIXTURES_DIR, "exceptions.json"), exc_path)

            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-23")

            with open(os.path.join(rep_dir, "summary.json"), encoding="utf-8") as f:
                summary = json.load(f)
            with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                html_text = f.read()
            data = _extract_embedded_data(html_text)
            rows_by_cve = {
                (r["target"], r["id"]): r
                for r in data["rows"]
            }

            # CVE-2026-0001: expired yesterday (2026-12-22) -> NOT excepted, stays active, flagged
            r1 = rows_by_cve[("host-alpha", "CVE-2026-0001")]
            self.assertFalse(r1["excepted"])
            self.assertTrue(r1["expired_exception"])
            self.assertIn("host-alpha|CVE-2026-0001|deb|curl", summary["active_keys"])

            # CVE-2026-0002: expires today (2026-12-23) -> STILL valid, hidden from active
            r2 = rows_by_cve[("host-alpha", "CVE-2026-0002")]
            self.assertTrue(r2["excepted"])
            self.assertFalse(r2["expired_exception"])
            self.assertNotIn("host-alpha|CVE-2026-0002|deb|openssl", summary["active_keys"])

            # CVE-2026-0003: blank expires -> valid, hidden
            r3 = rows_by_cve[("host-alpha", "CVE-2026-0003")]
            self.assertTrue(r3["excepted"])
            self.assertNotIn("host-alpha|CVE-2026-0003|deb|zlib1g", summary["active_keys"])

            # CVE-2026-0004: invalid date 2026-02-30 -> NOT excepted, invalid date flagged
            r4 = rows_by_cve[("host-alpha", "CVE-2026-0004")]
            self.assertFalse(r4["excepted"])
            self.assertTrue(r4["invalid_exception_date"])
            self.assertIn("host-alpha|CVE-2026-0004|deb|libssl3", summary["active_keys"])

            # CVE-2026-0005: in_triage -> NOT excepted, stays active, flagged in_triage
            r5 = rows_by_cve[("host-alpha", "CVE-2026-0005")]
            self.assertFalse(r5["excepted"])
            self.assertTrue(r5["in_triage"])
            self.assertIn("host-alpha|CVE-2026-0005|deb|ca-certificates", summary["active_keys"])

            # KPIs & warnings
            self.assertEqual(summary["kpis"]["excepted_count"], 2)
            self.assertEqual(summary["kpis"]["expired_exceptions"], 1)
            self.assertEqual(summary["kpis"]["invalid_exception_dates"], 2)
            self.assertTrue(len(data["exception_warnings"]) == 2)
            self.assertIn("例外已到期", html_text)
            self.assertIn("評估中", html_text)

    def test_acceptance_17_partial_package_exception(self):
        today = "2026-12-23"
        exc_only_man = [
            {
                "id": "CVE-2025-48384",
                "target": "*",
                "package": "git-man",
                "reason": "only docs",
                "expires": "",
                "status": "risk_accepted",
            }
        ]
        # Partial rule on git-man must NOT hide finding affecting ["git", "git-man"]
        ev = report_gen.evaluate_exception(
            exc_only_man,
            "host-alpha",
            "CVE-2025-48384",
            "git",
            today_str=today,
            source_package="git",
            affected_packages=["git", "git-man"],
        )
        self.assertFalse(ev["excepted"])
        self.assertIn("git-man", ev["partial_exception"])
        self.assertIsNone(
            report_gen.is_exception_match(
                exc_only_man,
                "host-alpha",
                "CVE-2025-48384",
                "git",
                today_str=today,
                source_package="git",
                affected_packages=["git", "git-man"],
            )
        )

        # Rule targeting source_package="git" hides the whole finding
        exc_source = [{"id": "CVE-2025-48384", "target": "*", "package": "git", "expires": ""}]
        ev_src = report_gen.evaluate_exception(
            exc_source,
            "host-alpha",
            "CVE-2025-48384",
            "git-man",
            today_str=today,
            source_package="git",
            affected_packages=["git", "git-man"],
        )
        self.assertTrue(ev_src["excepted"])

        # Rule targeting "*" hides the whole finding
        exc_star = [{"id": "CVE-2025-48384", "target": "*", "package": "*", "expires": ""}]
        self.assertIsNotNone(
            report_gen.is_exception_match(
                exc_star,
                "host-alpha",
                "CVE-2025-48384",
                "git",
                today_str=today,
                source_package="git",
                affected_packages=["git", "git-man"],
            )
        )

        # Combined rules covering every affected package hide the whole finding
        exc_both = [
            {"id": "CVE-2025-48384", "target": "*", "package": "git-man", "expires": ""},
            {"id": "CVE-2025-48384", "target": "*", "package": "git-core", "expires": ""},
        ]
        ev_both = report_gen.evaluate_exception(
            exc_both,
            "host-alpha",
            "CVE-2025-48384",
            "git-core",
            today_str=today,
            source_package="git",
            affected_packages=["git-core", "git-man"],
        )
        self.assertTrue(ev_both["excepted"])

    def test_scanpack_menu_exceptions_rejects_bad_date(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = os.environ.copy()
            env.update({
                "SCANPACK_BIN_DIR": os.path.join(tmp, "bin"),
                "SCANPACK_CACHE_DIR": os.path.join(tmp, "cache"),
                "SCANPACK_REPORT_ROOT": os.path.join(tmp, "reports"),
                "SCANPACK_EXC_DIR": os.path.join(tmp, "exceptions"),
                "SCANPACK_WORK_DIR": os.path.join(tmp, "work"),
                "SCANPACK_COLLECTED_DIR": os.path.join(tmp, "collected"),
                "SCANPACK_IMAGES_DIR": os.path.join(tmp, "images"),
                "SCANPACK_INVENTORY_DIR": os.path.join(tmp, "inventory"),
                "SCANPACK_LIB_ONLY": "1",
            })
            # Try invalid date 2026-02-30 first, then valid date 2026-12-31
            user_input = "2\nCVE-2026-1234\n*\ncurl\ntest reason\n2026-02-30\n2026-12-31\n"
            proc = subprocess.run(
                ["bash", "-c", f'source "{SCANPACK_SH}" && menu_exceptions'],
                input=user_input,
                text=True,
                capture_output=True,
                env=env,
                check=True,
            )
            self.assertIn("到期日格式錯誤", proc.stdout)
            exc_file = os.path.join(tmp, "exceptions", "ignore.json")
            with open(exc_file, encoding="utf-8") as f:
                saved = json.load(f)["exceptions"]
            self.assertEqual(len(saved), 1)
            self.assertEqual(saved[0]["id"], "CVE-2026-1234")
            self.assertEqual(saved[0]["expires"], "2026-12-31")


class TestBatch1EngineFailuresP12(unittest.TestCase):
    """Acceptance #10 and #11: corrupt/missing outputs, legacy no engines.json, OSV exit codes, skipped/not_selected."""

    def test_load_json_safe_handles_missing_empty_and_corrupt(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIsNone(report_gen.load_json_safe(os.path.join(tmp, "does-not-exist.json")))
            empty_p = os.path.join(tmp, "empty.json")
            open(empty_p, "w", encoding="utf-8").close()
            self.assertIsNone(report_gen.load_json_safe(empty_p))
            corrupt_p = os.path.join(tmp, "corrupt.json")
            with open(corrupt_p, "w", encoding="utf-8") as f:
                f.write("{broken json [")
            self.assertIsNone(report_gen.load_json_safe(corrupt_p))

    def test_acceptance_10_missing_and_corrupt_json_never_ok(self):
        with tempfile.TemporaryDirectory() as tmp:
            rep_dir = os.path.join(tmp, "20261223-120001")
            raw_dir = os.path.join(rep_dir, "raw")
            shutil.copytree(os.path.join(FIXTURES_DIR, "raw"), raw_dir)
            shutil.copyfile(os.path.join(FIXTURES_DIR, "targets.json"), os.path.join(rep_dir, "targets.json"))
            exc_path = os.path.join(tmp, "ignore.json")
            shutil.copyfile(os.path.join(FIXTURES_DIR, "exceptions.json"), exc_path)

            # Delete host-beta's Grype output (even though host-beta-engines.json says ok!)
            os.remove(os.path.join(raw_dir, "host-beta-grype.json"))
            # Put corrupt JSON in host-beta's OSV output
            with open(os.path.join(raw_dir, "host-beta-osv.json"), "w", encoding="utf-8") as f:
                f.write('{"results": [CORRUPT')

            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-23")

            with open(os.path.join(rep_dir, "summary.json"), encoding="utf-8") as f:
                summary = json.load(f)
            with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                html_text = f.read()
            data = _extract_embedded_data(html_text)

            # Under P0-2, Ubuntu host-alpha without Canonical index is also scan_incomplete alongside host-beta
            self.assertEqual(summary["kpis"]["incomplete_targets"], 2)
            self.assertFalse(summary["target_engines"]["host-alpha"]["scan_incomplete"])
            beta_eng = summary["target_engines"]["host-beta"]
            self.assertTrue(beta_eng["scan_incomplete"])
            self.assertEqual(beta_eng["engines"]["grype"]["status"], "failed")
            self.assertEqual(beta_eng["engines"]["grype"]["reason"], "invalid_or_missing_output")
            self.assertEqual(beta_eng["engines"]["osv"]["status"], "failed")
            self.assertEqual(beta_eng["engines"]["osv"]["reason"], "invalid_or_missing_output")

            cards = {c["name"]: c for c in data["target_cards"]}
            self.assertEqual(cards["host-beta"]["level"], "incomplete")
            self.assertNotEqual(cards["host-beta"]["label"], "正常")
            self.assertIn("掃描不完整", cards["host-beta"]["label"])

            # Verify generated HTML JS syntax with node --check
            node_bin = shutil.which("node")
            self.assertIsNotNone(node_bin, "node is required to check generated report.html <script>")
            js_path = os.path.join(tmp, "report_script.js")
            with open(js_path, "w", encoding="utf-8") as f:
                f.write(_extract_script_block(html_text))
            chk = subprocess.run([node_bin, "--check", js_path], capture_output=True, text=True)
            self.assertEqual(chk.returncode, 0, msg=chk.stderr)

    def test_crit_and_eol_host_with_incomplete_scan_annotates_label(self):
        with tempfile.TemporaryDirectory() as tmp:
            rep_dir = os.path.join(tmp, "20261223-120003")
            raw_dir = os.path.join(rep_dir, "raw")
            shutil.copytree(os.path.join(FIXTURES_DIR, "raw"), raw_dir)
            shutil.copyfile(os.path.join(FIXTURES_DIR, "targets.json"), os.path.join(rep_dir, "targets.json"))
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            # host-alpha has HIGH fixable (CVE-2026-0002 in openssl) -> crit; remove osv output -> incomplete
            os.remove(os.path.join(raw_dir, "host-alpha-osv.json"))
            # host-beta is Ubuntu 20.04 (past standard EOL on 2026-12-23) with low non-fixable -> eol; corrupt grype output -> incomplete
            rt_beta_path = os.path.join(raw_dir, "host-beta-runtime.json")
            with open(rt_beta_path, encoding="utf-8") as f:
                rt_beta = json.load(f)
            rt_beta["os_pretty"] = "Ubuntu 20.04.6 LTS"
            with open(rt_beta_path, "w", encoding="utf-8") as f:
                json.dump(rt_beta, f)
            with open(os.path.join(raw_dir, "host-beta-grype.json"), "w", encoding="utf-8") as f:
                f.write("{corrupt")

            # Provide official Ubuntu status index for CVE-2026-0002 so host-alpha is fixable -> crit
            import io, tarfile
            tar_path = os.path.join(tmp, "osv.tar")
            db_path = os.path.join(tmp, "status.sqlite")
            osv_rec = {
                "id": "UBUNTU-CVE-2026-0002",
                "upstream": ["CVE-2026-0002"],
                "modified": "2026-12-23T00:00:00Z",
                "severity": [{"type": "Ubuntu", "score": "high"}],
                "affected": [{
                    "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "openssl"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.13-0ubuntu3.1"}]}],
                    "ecosystem_specific": {"availability": "No subscription required"},
                }],
            }
            with tarfile.open(tar_path, "w") as tf:
                raw_b = json.dumps(osv_rec).encode("utf-8")
                ti = tarfile.TarInfo("osv/cve/2026/UBUNTU-CVE-2026-0002.json")
                ti.size = len(raw_b)
                tf.addfile(ti, io.BytesIO(raw_b))
            ubuntu_status.update(db_path=db_path, from_tar=tar_path)

            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-23", ubuntu_db=db_path)
            with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                data = _extract_embedded_data(f.read())
            cards = {c["name"]: c for c in data["target_cards"]}
            self.assertEqual(cards["host-alpha"]["level"], "crit")
            self.assertIn("掃描不完整", cards["host-alpha"]["label"])
            # Under P0-2 4-level lamp (crit -> incomplete -> warn -> ok), EOL is under warn so incomplete takes precedence
            self.assertEqual(cards["host-beta"]["level"], "incomplete")
            self.assertTrue(cards["host-beta"]["eol"])
            self.assertIn("掃描不完整", cards["host-beta"]["label"])

    def test_legacy_without_engines_json_marks_no_record_as_incomplete(self):
        with tempfile.TemporaryDirectory() as tmp:
            rep_dir = os.path.join(tmp, "20261223-120002")
            raw_dir = os.path.join(rep_dir, "raw")
            shutil.copytree(os.path.join(FIXTURES_DIR, "raw"), raw_dir)
            shutil.copyfile(os.path.join(FIXTURES_DIR, "targets.json"), os.path.join(rep_dir, "targets.json"))
            exc_path = os.path.join(tmp, "ignore.json")
            shutil.copyfile(os.path.join(FIXTURES_DIR, "exceptions.json"), exc_path)

            # Remove engines.json for host-beta and remove its osv output
            os.remove(os.path.join(raw_dir, "host-beta-engines.json"))
            os.remove(os.path.join(raw_dir, "host-beta-osv.json"))

            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-23")
            with open(os.path.join(rep_dir, "summary.json"), encoding="utf-8") as f:
                summary = json.load(f)
            beta_eng = summary["target_engines"]["host-beta"]
            self.assertTrue(beta_eng["scan_incomplete"])
            self.assertEqual(beta_eng["engines"]["trivy"]["status"], "ok")
            self.assertEqual(beta_eng["engines"]["osv"]["status"], "no_record")

    def test_legacy_without_engines_json_rejects_invalid_schema_output(self):
        for idx, bad_payload in enumerate(({"error": "db missing"}, {}, [])):
            with self.subTest(payload=bad_payload):
                with tempfile.TemporaryDirectory() as tmp:
                    rep_dir = os.path.join(tmp, f"20261223-12002{idx}")
                    raw_dir = os.path.join(rep_dir, "raw")
                    shutil.copytree(os.path.join(FIXTURES_DIR, "raw"), raw_dir)
                    shutil.copyfile(os.path.join(FIXTURES_DIR, "targets.json"), os.path.join(rep_dir, "targets.json"))
                    exc_path = os.path.join(tmp, "ignore.json")
                    shutil.copyfile(os.path.join(FIXTURES_DIR, "exceptions.json"), exc_path)

                    # Legacy report: no host-beta-engines.json, and host-beta-grype.json is valid JSON with wrong schema
                    os.remove(os.path.join(raw_dir, "host-beta-engines.json"))
                    with open(os.path.join(raw_dir, "host-beta-grype.json"), "w", encoding="utf-8") as f:
                        json.dump(bad_payload, f)

                    verified = report_gen.verify_target_engines(raw_dir, "host-beta")
                    self.assertFalse(verified["has_record"])
                    self.assertTrue(verified["scan_incomplete"])
                    self.assertEqual(verified["engines"]["grype"]["status"], "failed")
                    self.assertNotIn(verified["engines"]["grype"]["status"], ("ok", "no_record"))
                    self.assertEqual(verified["engines"]["grype"]["reason"], "invalid_output_schema")

                    report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-23")
                    with open(os.path.join(rep_dir, "summary.json"), encoding="utf-8") as f:
                        summary = json.load(f)
                    with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                        data = _extract_embedded_data(f.read())

                    beta_eng = summary["target_engines"]["host-beta"]
                    self.assertTrue(beta_eng["scan_incomplete"])
                    self.assertEqual(beta_eng["engines"]["grype"]["status"], "failed")

                    cards = {c["name"]: c for c in data["target_cards"]}
                    self.assertEqual(cards["host-beta"]["level"], "incomplete")
                    self.assertNotEqual(cards["host-beta"]["label"], "正常")
                    self.assertIn("掃描不完整", cards["host-beta"]["label"])

    def test_mid_parse_exception_isolates_partial_results_and_completes_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            rep_dir = os.path.join(tmp, "20261223-120004")
            raw_dir = os.path.join(rep_dir, "raw")
            shutil.copytree(os.path.join(FIXTURES_DIR, "raw"), raw_dir)
            shutil.copyfile(os.path.join(FIXTURES_DIR, "targets.json"), os.path.join(rep_dir, "targets.json"))
            exc_path = os.path.join(tmp, "ignore.json")
            shutil.copyfile(os.path.join(FIXTURES_DIR, "exceptions.json"), exc_path)

            # Put 2 matches into host-beta-grype.json: 1st succeeds into staging, 2nd triggers RuntimeError
            with open(os.path.join(raw_dir, "host-beta-grype.json"), "w", encoding="utf-8") as f:
                json.dump({
                    "descriptor": {"name": "grype", "version": "0.100.0"},
                    "matches": [
                        {
                            "vulnerability": {"id": "CVE-2026-9991", "severity": "High", "description": "half parsed"},
                            "artifact": {"name": "pkg-ghost-1", "version": "1.0", "type": "deb"},
                        },
                        {
                            "vulnerability": {"id": "CVE-2026-9992", "severity": "Critical", "description": "boom"},
                            "artifact": {"name": "pkg-ghost-2", "version": "2.0", "type": "deb"},
                        },
                    ],
                }, f)

            orig_merge = report_gen._merge_finding

            def _boom_on_second(findings_dict, **kwargs):
                if kwargs.get("cid") == "CVE-2026-9992":
                    raise RuntimeError("simulated mid-parse crash")
                return orig_merge(findings_dict, **kwargs)

            with mock.patch.object(report_gen, "_merge_finding", side_effect=_boom_on_second):
                report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-23")

            with open(os.path.join(rep_dir, "summary.json"), encoding="utf-8") as f:
                summary = json.load(f)
            with open(os.path.join(rep_dir, "findings.csv"), encoding="utf-8-sig") as f:
                csv_rows = list(csv.DictReader(f))
            with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                data = _extract_embedded_data(f.read())

            beta_eng = summary["target_engines"]["host-beta"]
            self.assertTrue(beta_eng["scan_incomplete"])
            self.assertEqual(beta_eng["engines"]["grype"]["status"], "failed")
            self.assertIn("parse_error", beta_eng["engines"]["grype"]["reason"])
            self.assertEqual(beta_eng["engines"]["grype"]["reason"], "parse_error: RuntimeError")
            # Under P0-2, Ubuntu host-alpha without Canonical index is also scan_incomplete alongside host-beta
            self.assertEqual(summary["kpis"]["incomplete_targets"], 2)
            self.assertFalse(summary["target_engines"]["host-alpha"]["scan_incomplete"])

            cards = {c["name"]: c for c in data["target_cards"]}
            self.assertEqual(cards["host-beta"]["level"], "incomplete")
            self.assertNotEqual(cards["host-beta"]["label"], "正常")
            self.assertIn("掃描不完整", cards["host-beta"]["label"])

            # Verify partial 1st match (CVE-2026-9991) and raw_totals/engine_counts did NOT leak
            csv_cves = {(r["Target"], r["CVE/ID"]) for r in csv_rows}
            self.assertIn(("host-beta", "CVE-2026-0010"), csv_cves)
            self.assertNotIn(("host-beta", "CVE-2026-9991"), csv_cves)
            self.assertNotIn(("host-beta", "CVE-2026-9992"), csv_cves)

            all_keys = set(summary["active_keys"]) | set(summary["key_meta"].keys())
            self.assertFalse(any("CVE-2026-9991" in k or "CVE-2026-9992" in k for k in all_keys))

            beta_grype = summary["host_engine_counts"]["host-beta"]["grype"]
            self.assertEqual(beta_grype["status"], "failed")
            self.assertEqual(beta_grype["raw_total"], 0)
            self.assertEqual(beta_grype["total"], 0)

            # host-alpha had 1 grype finding (CVE-2026-0001); host-beta's 2 matches must not be counted
            self.assertEqual(summary["engine_counts"].get("grype", 0), 1)
            self.assertEqual(summary["engine_breakdown"]["grype"]["raw_total"], 1)
            self.assertEqual(summary["engine_breakdown"]["grype"]["total"], 1)
            self.assertEqual(summary["engine_breakdown"]["grype"]["status_counts"].get("failed"), 1)

    def _make_mock_bin(self, bin_dir: str, name: str, script_body: str):
        os.makedirs(bin_dir, exist_ok=True)
        p = os.path.join(bin_dir, name)
        with open(p, "w", encoding="utf-8") as f:
            f.write("#!/usr/bin/env bash\n" + script_body + "\n")
        os.chmod(p, os.stat(p).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        return p

    def _scanpack_env(self, tmp: str) -> dict:
        env = os.environ.copy()
        env.update({
            "SCANPACK_BIN_DIR": os.path.join(tmp, "bin"),
            "SCANPACK_CACHE_DIR": os.path.join(tmp, "cache"),
            "SCANPACK_REPORT_ROOT": os.path.join(tmp, "reports"),
            "SCANPACK_EXC_DIR": os.path.join(tmp, "exceptions"),
            "SCANPACK_WORK_DIR": os.path.join(tmp, "work"),
            "SCANPACK_COLLECTED_DIR": os.path.join(tmp, "collected"),
            "SCANPACK_IMAGES_DIR": os.path.join(tmp, "images"),
            "SCANPACK_INVENTORY_DIR": os.path.join(tmp, "inventory"),
            "SCANPACK_LIB_ONLY": "1",
        })
        return env

    def test_acceptance_11_osv_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = self._scanpack_env(tmp)
            raw_dir = os.path.join(tmp, "raw")
            os.makedirs(raw_dir, exist_ok=True)
            bin_dir = env["SCANPACK_BIN_DIR"]

            # exit 0 -> ok
            mock0 = self._make_mock_bin(bin_dir, "osv0", 'exit 0')
            proc0 = subprocess.run(
                ["bash", "-c", f'source "{SCANPACK_SH}" && run_engine_cmd host1 osv "{raw_dir}" "{mock0}"'],
                capture_output=True, text=True, env=env, check=True,
            )
            self.assertNotIn("[WARN]", proc0.stderr)
            with open(os.path.join(raw_dir, "host1-engines.json"), encoding="utf-8") as f:
                eng0 = json.load(f)
            self.assertEqual(eng0["osv"]["status"], "ok")
            self.assertEqual(eng0["osv"]["exit_code"], 0)
            self.assertFalse(os.path.exists(os.path.join(raw_dir, "host1-osv.err.log")))

            # exit 1 (vulns found) -> ok, no warning, no err.log
            mock1 = self._make_mock_bin(bin_dir, "osv1", 'echo "some info" >&2; exit 1')
            proc1 = subprocess.run(
                ["bash", "-c", f'source "{SCANPACK_SH}" && run_engine_cmd host2 osv "{raw_dir}" "{mock1}"'],
                capture_output=True, text=True, env=env, check=True,
            )
            self.assertNotIn("[WARN]", proc1.stderr)
            with open(os.path.join(raw_dir, "host2-engines.json"), encoding="utf-8") as f:
                eng1 = json.load(f)
            self.assertEqual(eng1["osv"]["status"], "ok")
            self.assertEqual(eng1["osv"]["exit_code"], 1)
            self.assertEqual(eng1["osv"]["reason"], "vulnerabilities_found")
            self.assertFalse(os.path.exists(os.path.join(raw_dir, "host2-osv.err.log")))

            # exit 127 -> failed, err.log preserved
            mock127 = self._make_mock_bin(bin_dir, "osv127", 'echo "general error" >&2; exit 127')
            proc127 = subprocess.run(
                ["bash", "-c", f'source "{SCANPACK_SH}" && run_engine_cmd host3 osv "{raw_dir}" "{mock127}"'],
                capture_output=True, text=True, env=env, check=True,
            )
            self.assertIn("[WARN]", proc127.stderr)
            with open(os.path.join(raw_dir, "host3-engines.json"), encoding="utf-8") as f:
                eng3 = json.load(f)
            self.assertEqual(eng3["osv"]["status"], "failed")
            self.assertEqual(eng3["osv"]["exit_code"], 127)
            self.assertEqual(eng3["osv"]["reason"], "general_error")
            self.assertTrue(os.path.exists(os.path.join(raw_dir, "host3-osv.err.log")))

            # exit 128 -> failed (no packages found)
            mock128 = self._make_mock_bin(bin_dir, "osv128", 'echo "no packages found" >&2; exit 128')
            proc128 = subprocess.run(
                ["bash", "-c", f'source "{SCANPACK_SH}" && run_engine_cmd host4 osv "{raw_dir}" "{mock128}"'],
                capture_output=True, text=True, env=env, check=True,
            )
            self.assertIn("[WARN]", proc128.stderr)
            with open(os.path.join(raw_dir, "host4-engines.json"), encoding="utf-8") as f:
                eng4 = json.load(f)
            self.assertEqual(eng4["osv"]["status"], "failed")
            self.assertEqual(eng4["osv"]["exit_code"], 128)
            self.assertEqual(eng4["osv"]["reason"], "no_packages_found")

    def test_scan_rootfs_skipped_and_not_selected(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = self._scanpack_env(tmp)
            bin_dir = env["SCANPACK_BIN_DIR"]
            src_dir = os.path.join(tmp, "rootfs")
            os.makedirs(os.path.join(src_dir, "etc"), exist_ok=True)
            with open(os.path.join(src_dir, "etc", "os-release"), "w", encoding="utf-8") as f:
                f.write('PRETTY_NAME="Ubuntu 24.04.1 LTS"\n')

            # Case A: syft fails -> grype & osv are skipped (syft_failed); trivy succeeds
            self._make_mock_bin(
                bin_dir,
                "trivy",
                'out=""; while [ "$#" -gt 0 ]; do if [ "$1" = "--output" ]; then out="$2"; shift 2; else shift; fi; done; printf "{\\"SchemaVersion\\":2,\\"ArtifactName\\":\\"mock\\",\\"Results\\":[]}" > "$out"; exit 0',
            )
            self._make_mock_bin(bin_dir, "syft", 'echo "syft boom" >&2; exit 2')
            self._make_mock_bin(bin_dir, "grype", 'exit 0')
            self._make_mock_bin(bin_dir, "osv-scanner", 'exit 0')

            raw_a = os.path.join(tmp, "raw_a")
            os.makedirs(raw_a, exist_ok=True)
            subprocess.run(
                ["bash", "-c", f'source "{SCANPACK_SH}" && scan_rootfs_target hostA "{src_dir}" "{raw_a}" "trivy grype osv"'],
                capture_output=True, text=True, env=env, check=True,
            )
            with open(os.path.join(raw_a, "hostA-engines.json"), encoding="utf-8") as f:
                eng_a = json.load(f)
            self.assertEqual(eng_a["trivy"]["status"], "ok")
            self.assertEqual(eng_a["syft"]["status"], "failed")
            self.assertEqual(eng_a["grype"]["status"], "skipped")
            self.assertEqual(eng_a["grype"]["reason"], "syft_failed")
            self.assertEqual(eng_a["osv"]["status"], "skipped")
            self.assertEqual(eng_a["osv"]["reason"], "syft_failed")

            # Case B: only trivy selected -> syft, grype, osv recorded as not_selected, verify_target_engines -> not incomplete
            raw_b = os.path.join(tmp, "raw_b")
            os.makedirs(raw_b, exist_ok=True)
            subprocess.run(
                ["bash", "-c", f'source "{SCANPACK_SH}" && scan_rootfs_target hostB "{src_dir}" "{raw_b}" "trivy"'],
                capture_output=True, text=True, env=env, check=True,
            )
            with open(os.path.join(raw_b, "hostB-engines.json"), encoding="utf-8") as f:
                eng_b = json.load(f)
            self.assertEqual(eng_b["trivy"]["status"], "ok")
            self.assertEqual(eng_b["syft"]["status"], "not_selected")
            self.assertEqual(eng_b["grype"]["status"], "not_selected")
            self.assertEqual(eng_b["osv"]["status"], "not_selected")

            verified_b = report_gen.verify_target_engines(raw_b, "hostB")
            self.assertFalse(verified_b["scan_incomplete"])

    def test_skipped_engine_status_marks_host_incomplete_in_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            rep_dir = os.path.join(tmp, "20261223-120010")
            raw_dir = os.path.join(rep_dir, "raw")
            shutil.copytree(os.path.join(FIXTURES_DIR, "raw"), raw_dir)
            shutil.copyfile(os.path.join(FIXTURES_DIR, "targets.json"), os.path.join(rep_dir, "targets.json"))
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            # host-alpha: syft failed -> grype & osv skipped
            with open(os.path.join(raw_dir, "host-alpha-engines.json"), "w", encoding="utf-8") as f:
                json.dump({
                    "trivy": {"status": "ok", "exit_code": 0, "reason": ""},
                    "syft": {"status": "failed", "exit_code": 2, "reason": "exit_2"},
                    "grype": {"status": "skipped", "exit_code": None, "reason": "syft_failed"},
                    "osv": {"status": "skipped", "exit_code": None, "reason": "syft_failed"},
                }, f)

            # host-beta: only grype skipped, others ok, low non-fixable vulns
            with open(os.path.join(raw_dir, "host-beta-engines.json"), "w", encoding="utf-8") as f:
                json.dump({
                    "trivy": {"status": "ok", "exit_code": 0, "reason": ""},
                    "syft": {"status": "ok", "exit_code": 0, "reason": ""},
                    "grype": {"status": "skipped", "exit_code": None, "reason": "skipped_by_user"},
                    "osv": {"status": "ok", "exit_code": 0, "reason": ""},
                }, f)

            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-23")
            with open(os.path.join(rep_dir, "summary.json"), encoding="utf-8") as f:
                summary = json.load(f)
            with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                data = _extract_embedded_data(f.read())

            self.assertEqual(summary["kpis"]["incomplete_targets"], 2)
            self.assertTrue(summary["target_engines"]["host-alpha"]["scan_incomplete"])
            self.assertEqual(summary["target_engines"]["host-alpha"]["engines"]["grype"]["status"], "skipped")
            self.assertTrue(summary["target_engines"]["host-beta"]["scan_incomplete"])
            self.assertEqual(summary["target_engines"]["host-beta"]["engines"]["grype"]["status"], "skipped")

            cards = {c["name"]: c for c in data["target_cards"]}
            self.assertTrue(cards["host-alpha"]["scan_incomplete"])
            self.assertIn("掃描不完整", cards["host-alpha"]["label"])
            self.assertNotEqual(cards["host-alpha"]["label"], "正常")

            self.assertTrue(cards["host-beta"]["scan_incomplete"])
            self.assertEqual(cards["host-beta"]["level"], "incomplete")
            self.assertIn("掃描不完整", cards["host-beta"]["label"])
            self.assertNotEqual(cards["host-beta"]["label"], "正常")


class TestBatch1EngineSchemaValidation(unittest.TestCase):
    """Validate real zero-finding schemas and reject invalid/error schemas cleanly."""

    def test_valid_zero_finding_outputs_for_all_four_engines(self):
        # Trivy valid zero-finding variants
        self.assertTrue(report_gen.validate_engine_output("trivy", {
            "SchemaVersion": 2, "ArtifactName": "alpine:3.23", "Results": []
        }))
        self.assertTrue(report_gen.validate_engine_output("trivy", {
            "SchemaVersion": 2, "ArtifactName": "alpine:3.23", "Results": None
        }))
        self.assertTrue(report_gen.validate_engine_output("trivy", {
            "SchemaVersion": 2,
            "ArtifactName": "alpine:3.23",
            "Results": [{"Target": "alpine:3.23 (alpine 3.23)", "Class": "os-pkgs", "Type": "alpine", "Vulnerabilities": None}],
        }))
        # Grype valid zero-finding variants
        self.assertTrue(report_gen.validate_engine_output("grype", {
            "matches": [], "descriptor": {"name": "grype", "version": "0.100.0"}
        }))
        self.assertTrue(report_gen.validate_engine_output("grype", {
            "matches": [], "source": {"type": "sbom", "target": "alpine323.cdx.json"}
        }))
        # OSV-Scanner real zero-finding output (verified on alpine323-osv.json)
        self.assertTrue(report_gen.validate_engine_output("osv", {
            "results": [], "experimental_config": {"licenses": {"summary": False}}
        }))
        self.assertTrue(report_gen.validate_engine_output("osv", {"results": None}))
        # Syft CycloneDX zero-component / valid output
        self.assertTrue(report_gen.validate_engine_output("syft", {
            "bomFormat": "CycloneDX", "specVersion": "1.5", "components": []
        }))

        # End-to-end cmd_report with zero-finding valid outputs -> host is NOT incomplete and shows "正常"
        with tempfile.TemporaryDirectory() as tmp:
            rep_dir = os.path.join(tmp, "20261224-001125")
            raw_dir = os.path.join(rep_dir, "raw")
            os.makedirs(raw_dir, exist_ok=True)
            with open(os.path.join(rep_dir, "targets.json"), "w", encoding="utf-8") as f:
                json.dump([{"name": "alpine323", "kind": "container-tar"}], f)
            with open(os.path.join(raw_dir, "alpine323-runtime.json"), "w", encoding="utf-8") as f:
                json.dump({"target_uid": "img-alpine323", "os_pretty": "Alpine Linux v3.23", "eol": False}, f)
            with open(os.path.join(raw_dir, "alpine323-engines.json"), "w", encoding="utf-8") as f:
                json.dump({e: {"status": "ok", "exit_code": 0, "reason": ""} for e in ("trivy", "syft", "grype", "osv")}, f)
            with open(os.path.join(raw_dir, "alpine323-trivy.json"), "w", encoding="utf-8") as f:
                json.dump({"SchemaVersion": 2, "ArtifactName": "alpine:3.23", "Results": [{"Target": "alpine:3.23", "Vulnerabilities": None}]}, f)
            with open(os.path.join(raw_dir, "alpine323.cdx.json"), "w", encoding="utf-8") as f:
                json.dump({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []}, f)
            with open(os.path.join(raw_dir, "alpine323-grype.json"), "w", encoding="utf-8") as f:
                json.dump({"matches": [], "descriptor": {"name": "grype"}}, f)
            with open(os.path.join(raw_dir, "alpine323-osv.json"), "w", encoding="utf-8") as f:
                json.dump({"results": [], "experimental_config": {}}, f)
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-23")
            with open(os.path.join(rep_dir, "summary.json"), encoding="utf-8") as f:
                summary = json.load(f)
            with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                data = _extract_embedded_data(f.read())

            self.assertEqual(summary["kpis"]["incomplete_targets"], 0)
            self.assertFalse(summary["target_engines"]["alpine323"]["scan_incomplete"])
            for eng in ("trivy", "syft", "grype", "osv"):
                self.assertEqual(summary["target_engines"]["alpine323"]["engines"][eng]["status"], "ok")
            cards = {c["name"]: c for c in data["target_cards"]}
            self.assertEqual(cards["alpine323"]["level"], "ok")
            self.assertEqual(cards["alpine323"]["label"], "正常")

    def test_invalid_schemas_and_types_mark_failed_without_crashing_report(self):
        bad_payloads = [
            {},
            [],
            "hello",
            123,
            True,
            {"error": "boom"},
        ]
        for eng in ("trivy", "grype", "osv", "syft"):
            for payload in bad_payloads:
                self.assertFalse(report_gen.validate_engine_output(eng, payload), msg=f"{eng} should reject {payload!r}")

        # Field-level type errors
        self.assertFalse(report_gen.validate_engine_output("trivy", {"SchemaVersion": True, "ArtifactName": "x", "Results": []}))
        self.assertFalse(report_gen.validate_engine_output("trivy", {"SchemaVersion": "2", "ArtifactName": "x", "Results": []}))
        self.assertFalse(report_gen.validate_engine_output("trivy", {"SchemaVersion": 2, "ArtifactName": 123, "Results": []}))
        self.assertFalse(report_gen.validate_engine_output("trivy", {"SchemaVersion": 2, "ArtifactName": "x", "Results": "bad"}))
        self.assertFalse(report_gen.validate_engine_output("grype", {"matches": "not-a-list", "descriptor": {}}))
        self.assertFalse(report_gen.validate_engine_output("grype", {"matches": []}))  # missing descriptor & source
        self.assertFalse(report_gen.validate_engine_output("osv", {"results": [], "error": "failed"}))
        self.assertFalse(report_gen.validate_engine_output("osv", {"results": "bad"}))
        self.assertFalse(report_gen.validate_engine_output("syft", {"bomFormat": "SPDX", "specVersion": "1.5"}))
        self.assertFalse(report_gen.validate_engine_output("syft", {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": "bad"}))

        # Run cmd_report with invalid schemas on all 4 engines across targets -> must not crash & never show "正常"
        with tempfile.TemporaryDirectory() as tmp:
            rep_dir = os.path.join(tmp, "20261224-001126")
            raw_dir = os.path.join(rep_dir, "raw")
            os.makedirs(raw_dir, exist_ok=True)
            targets = [{"name": "h-empty"}, {"name": "h-err"}, {"name": "h-type"}, {"name": "h-str"}]
            with open(os.path.join(rep_dir, "targets.json"), "w", encoding="utf-8") as f:
                json.dump(targets, f)
            samples = {
                "h-empty": ({}, [], {"results": "bad"}, {}),
                "h-err": ({"error": "trivy err"}, {"error": "syft err"}, {"results": [], "error": "osv err"}, {"matches": "not-a-list", "descriptor": {}}),
                "h-type": ({"SchemaVersion": True, "ArtifactName": "x"}, {"bomFormat": "CycloneDX", "specVersion": 1.5}, {"results": 42}, {"matches": []}),
                "h-str": ("hello", 123, True, "bad"),
            }
            for tname, (tv, sy, ov, gr) in samples.items():
                with open(os.path.join(raw_dir, f"{tname}-runtime.json"), "w", encoding="utf-8") as f:
                    json.dump({"target_uid": f"uid-{tname}", "os_pretty": "Ubuntu 24.04.1 LTS", "eol": False}, f)
                with open(os.path.join(raw_dir, f"{tname}-engines.json"), "w", encoding="utf-8") as f:
                    json.dump({e: {"status": "ok", "exit_code": 0, "reason": ""} for e in ("trivy", "syft", "grype", "osv")}, f)
                with open(os.path.join(raw_dir, f"{tname}-trivy.json"), "w", encoding="utf-8") as f:
                    json.dump(tv, f)
                with open(os.path.join(raw_dir, f"{tname}.cdx.json"), "w", encoding="utf-8") as f:
                    json.dump(sy, f)
                with open(os.path.join(raw_dir, f"{tname}-osv.json"), "w", encoding="utf-8") as f:
                    json.dump(ov, f)
                with open(os.path.join(raw_dir, f"{tname}-grype.json"), "w", encoding="utf-8") as f:
                    json.dump(gr, f)
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-23")
            with open(os.path.join(rep_dir, "summary.json"), encoding="utf-8") as f:
                summary = json.load(f)
            with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                data = _extract_embedded_data(f.read())

            self.assertEqual(summary["kpis"]["incomplete_targets"], 4)
            cards = {c["name"]: c for c in data["target_cards"]}
            for tname in samples:
                te = summary["target_engines"][tname]
                self.assertTrue(te["scan_incomplete"])
                for eng in ("trivy", "syft", "grype", "osv"):
                    self.assertEqual(te["engines"][eng]["status"], "failed")
                    self.assertEqual(te["engines"][eng]["reason"], "invalid_output_schema")
                self.assertEqual(cards[tname]["level"], "incomplete")
                self.assertNotEqual(cards[tname]["label"], "正常")
                self.assertIn("掃描不完整", cards[tname]["label"])


class TestBatch1DiffExceptionSplit(unittest.TestCase):
    """Verify exception transition separation across build_per_host_diff, cmd_diff, and JS computeHostDiffs."""

    def _write_host_scan(self, rep_dir: str, vulns: list):
        raw_dir = os.path.join(rep_dir, "raw")
        os.makedirs(raw_dir, exist_ok=True)
        with open(os.path.join(rep_dir, "targets.json"), "w", encoding="utf-8") as f:
            json.dump([{"name": "host-diff", "kind": "host-collected"}], f)
        with open(os.path.join(raw_dir, "host-diff-runtime.json"), "w", encoding="utf-8") as f:
            json.dump({"target_uid": "uid-host-diff", "os_pretty": "Ubuntu 24.04.1 LTS", "eol": False}, f)
        with open(os.path.join(raw_dir, "host-diff-engines.json"), "w", encoding="utf-8") as f:
            json.dump({e: {"status": "ok", "exit_code": 0, "reason": ""} for e in ("trivy", "syft", "grype", "osv")}, f)
        with open(os.path.join(raw_dir, "host-diff-trivy.json"), "w", encoding="utf-8") as f:
            json.dump({
                "SchemaVersion": 2,
                "ArtifactName": "host-diff",
                "Results": [{"Target": "var/lib/dpkg/status", "Type": "ubuntu", "Vulnerabilities": vulns}],
            }, f)
        with open(os.path.join(raw_dir, "host-diff.cdx.json"), "w", encoding="utf-8") as f:
            json.dump({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []}, f)
        with open(os.path.join(raw_dir, "host-diff-grype.json"), "w", encoding="utf-8") as f:
            json.dump({"descriptor": {"name": "grype"}, "matches": []}, f)
        with open(os.path.join(raw_dir, "host-diff-osv.json"), "w", encoding="utf-8") as f:
            json.dump({"results": []}, f)

    def _run_js_diff_in_node(self, report_html: str, cur_summary: dict, prev_summary: dict) -> dict:
        node_bin = shutil.which("node")
        self.assertIsNotNone(node_bin, "node is required to test frontend computeHostDiffs")
        script_src = _extract_script_block(report_html)
        marker = "async function getCurSummary()"
        idx = script_src.find(marker)
        self.assertGreater(idx, 0, "Could not locate computeHostDiffs boundary in report.html script")
        # Keep helper definitions up to computeHostDiffs, plus renderDiffList, replacing DOM bindings with lightweight stubs
        prelude = """
const DATA = { generated_at: '', report_dir: '', tool_versions: {}, kpis: {}, target_cards: [], top_actions: [], blindspots: [], rows: [], rows_total: 0, engine_counts: {} };
const _els = {};
const _mkEl = () => ({ textContent: '', innerHTML: '', value: '', style: {}, disabled: false, classList: { add(){}, remove(){}, toggle(){} }, addEventListener(){}, appendChild(){}, querySelectorAll(){ return []; }, dataset: {} });
const document = {
  getElementById: (id) => (_els[id] || (_els[id] = _mkEl())),
  querySelectorAll: () => [],
};
const window = { location: { protocol: 'http:' } };
"""
        # Cut out initial top-level DOM rendering before renderDiffList/computeHostDiffs by extracting functions directly
        start_idx = script_src.find("function summaryHasEngines(")
        self.assertGreater(start_idx, 0)
        diff_funcs = script_src[start_idx:idx]
        harness = prelude + "\nconst esc = s => String(s ?? '').replace(/[&<>\"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',\"'\":'&#39;'}[c]));\nconst diffBox = _mkEl();\n" + diff_funcs + f"""
const curDoc = {json.dumps(cur_summary, ensure_ascii=False)};
const prevDoc = {json.dumps(prev_summary, ensure_ascii=False)};
const res = computeHostDiffs(curDoc, prevDoc, '');
renderDiffList(res, 'EMPTY', false);
console.log(JSON.stringify({{ diff: res, html: diffBox.innerHTML }}));
"""
        with tempfile.TemporaryDirectory() as js_tmp:
            js_path = os.path.join(js_tmp, "test_diff.js")
            with open(js_path, "w", encoding="utf-8") as f:
                f.write(harness)
            proc = subprocess.run([node_bin, js_path], capture_output=True, text=True, check=True)
        return json.loads(proc.stdout)

    def test_exception_transitions_and_legacy_fallback_across_backend_cmd_diff_and_js(self):
        with tempfile.TemporaryDirectory() as tmp:
            reports_root = os.path.join(tmp, "reports")
            base_dir = os.path.join(reports_root, "20261222-100000")
            cur_dir = os.path.join(reports_root, "20261223-100000")

            def _v(cid, pkg, sev="HIGH", fixed="1.0-2"):
                return {
                    "VulnerabilityID": cid,
                    "PkgName": pkg,
                    "InstalledVersion": "1.0-1",
                    "FixedVersion": fixed,
                    "Severity": sev,
                    "Title": f"Sample {cid}",
                }

            base_vulns = [
                _v("CVE-2026-1001", "pkg-exp"),       # excepted on day 1 -> expires on day 2 (reentered)
                _v("CVE-2026-1002", "pkg-bad-date"),  # excepted on day 1 -> invalid date on day 2 (reentered)
                _v("CVE-2026-1003", "pkg-triage"),    # excepted on day 1 -> in_triage on day 2 (reentered)
                _v("CVE-2026-1004", "pkg-newly-exc"), # active on day 1 -> excepted on day 2 (newly_excepted)
                _v("CVE-2026-1005", "pkg-resolved"),  # active on day 1 -> gone on day 2 (resolved)
                _v("CVE-2026-1006", "pkg-persisted"), # active on both days (persisted)
            ]
            cur_vulns = [
                _v("CVE-2026-1001", "pkg-exp"),
                _v("CVE-2026-1002", "pkg-bad-date"),
                _v("CVE-2026-1003", "pkg-triage"),
                _v("CVE-2026-1004", "pkg-newly-exc"),
                _v("CVE-2026-1006", "pkg-persisted"),
                _v("CVE-2026-1007", "pkg-added"),     # truly new on day 2 (added)
            ]

            self._write_host_scan(base_dir, base_vulns)
            self._write_host_scan(cur_dir, cur_vulns)

            exc_base = os.path.join(tmp, "exc_base.json")
            with open(exc_base, "w", encoding="utf-8") as f:
                json.dump({"exceptions": [
                    {"id": "CVE-2026-1001", "target": "*", "package": "pkg-exp", "reason": "temp waiver", "expires": "2026-12-22", "status": "risk_accepted"},
                    {"id": "CVE-2026-1002", "target": "*", "package": "pkg-bad-date", "reason": "valid yesterday", "expires": "2026-12-31", "status": "risk_accepted"},
                    {"id": "CVE-2026-1003", "target": "*", "package": "pkg-triage", "reason": "accepted yesterday", "expires": "", "status": "risk_accepted"},
                ]}, f)

            exc_cur = os.path.join(tmp, "exc_cur.json")
            with open(exc_cur, "w", encoding="utf-8") as f:
                json.dump({"exceptions": [
                    {"id": "CVE-2026-1001", "target": "*", "package": "pkg-exp", "reason": "temp waiver", "expires": "2026-12-22", "status": "risk_accepted"},
                    {"id": "CVE-2026-1002", "target": "*", "package": "pkg-bad-date", "reason": "typo date today", "expires": "2026-02-30", "status": "risk_accepted"},
                    {"id": "CVE-2026-1003", "target": "*", "package": "pkg-triage", "reason": "moved to triage", "expires": "", "status": "in_triage"},
                    {"id": "CVE-2026-1004", "target": "*", "package": "pkg-newly-exc", "reason": "new waiver", "expires": "2027-01-31", "status": "risk_accepted"},
                ]}, f)

            report_gen.cmd_report(base_dir, exc_base, today_str="2026-12-22")
            report_gen.cmd_report(cur_dir, exc_cur, prev_source=reports_root, today_str="2026-12-23")

            base_sum_path = os.path.join(base_dir, "summary.json")
            cur_sum_path = os.path.join(cur_dir, "summary.json")
            with open(base_sum_path, encoding="utf-8") as f:
                base_summary = json.load(f)
            with open(cur_sum_path, encoding="utf-8") as f:
                cur_summary = json.load(f)
            with open(os.path.join(cur_dir, "report.html"), encoding="utf-8") as f:
                cur_html = f.read()

            # summary.json checks
            self.assertEqual(base_summary["schema_version"], report_gen.SCHEMA_VERSION)
            self.assertEqual(cur_summary["schema_version"], report_gen.SCHEMA_VERSION)
            self.assertEqual(base_summary["excepted_keys"], [
                "host-diff|CVE-2026-1001|deb|pkg-exp",
                "host-diff|CVE-2026-1002|deb|pkg-bad-date",
                "host-diff|CVE-2026-1003|deb|pkg-triage",
            ])
            self.assertEqual(cur_summary["excepted_keys"], ["host-diff|CVE-2026-1004|deb|pkg-newly-exc"])
            self.assertIn("host-diff|CVE-2026-1004|deb|pkg-newly-exc", cur_summary["excepted_meta"])
            self.assertEqual(
                cur_summary["excepted_meta"]["host-diff|CVE-2026-1004|deb|pkg-newly-exc"]["exception_reason"],
                "new waiver",
            )

            # 1) Backend build_per_host_diff
            diff_res = report_gen.build_per_host_diff(cur_summary, reports_root)
            self.assertTrue(diff_res["has_exception_diff"])
            hd = diff_res["matched"][0]
            self.assertTrue(hd["has_exception_diff"])
            self.assertEqual(hd["reentered_count"], 3)
            self.assertEqual({x["id"] for x in hd["reentered_from_exception"]}, {"CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003"})
            self.assertEqual(hd["added_count"], 1)
            self.assertEqual([x["id"] for x in hd["added_sample"]], ["CVE-2026-1007"])
            self.assertEqual(hd["newly_excepted_count"], 1)
            self.assertEqual([x["id"] for x in hd["newly_excepted"]], ["CVE-2026-1004"])
            self.assertEqual(hd["resolved_count"], 1)
            self.assertEqual([x["id"] for x in hd["resolved_sample"]], ["CVE-2026-1005"])
            self.assertEqual(hd["persisted_count"], 1)

            # Also verify embedded report.html Tab 5 data matches
            rep_data = _extract_embedded_data(cur_html)
            self.assertEqual(rep_data["host_diffs"][0]["reentered_count"], 3)
            self.assertEqual(rep_data["host_diffs"][0]["newly_excepted_count"], 1)

            # 2) cmd_diff HTML & CSV
            diff_out = os.path.join(tmp, "diff_out")
            report_gen.cmd_diff(base_sum_path, cur_sum_path, diff_out)
            with open(os.path.join(diff_out, "diff.html"), encoding="utf-8") as f:
                diff_html = f.read()
            self.assertIn("例外失效，重新列入", diff_html)
            self.assertIn("已設例外", diff_html)
            self.assertNotIn("缺少例外明細資料", diff_html)
            with open(os.path.join(diff_out, "diff.csv"), encoding="utf-8-sig", newline="") as f:
                diff_rows = list(csv.DictReader(f))
            by_status = {}
            for row in diff_rows:
                by_status.setdefault(row["Status"], []).append(row)

            self.assertEqual(len(by_status.get("ADDED", [])), 1)
            self.assertEqual([r["CVE/ID"] for r in by_status["ADDED"]], ["CVE-2026-1007"])
            self.assertEqual(len(by_status.get("RESOLVED", [])), 1)
            self.assertEqual([r["CVE/ID"] for r in by_status["RESOLVED"]], ["CVE-2026-1005"])
            self.assertEqual(len(by_status.get("REENTERED_FROM_EXCEPTION", [])), 3)
            self.assertEqual(
                {r["CVE/ID"] for r in by_status["REENTERED_FROM_EXCEPTION"]},
                {"CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003"},
            )
            self.assertEqual(len(by_status.get("NEWLY_EXCEPTED", [])), 1)
            self.assertEqual([r["CVE/ID"] for r in by_status["NEWLY_EXCEPTED"]], ["CVE-2026-1004"])
            self.assertEqual(len(by_status.get("PERSISTED", [])), 1)
            self.assertEqual([r["CVE/ID"] for r in by_status["PERSISTED"]], ["CVE-2026-1006"])

            # 3) Frontend JS computeHostDiffs & renderDiffList via Node
            js_out = self._run_js_diff_in_node(cur_html, cur_summary, base_summary)
            js_hd = js_out["diff"]["matched"][0]
            self.assertTrue(js_out["diff"]["has_exception_diff"])
            self.assertEqual(js_hd["reentered_count"], 3)
            self.assertEqual({x["id"] for x in js_hd["reentered_from_exception"]}, {"CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003"})
            self.assertEqual(js_hd["added_count"], 1)
            self.assertEqual([x["id"] for x in js_hd["added_sample"]], ["CVE-2026-1007"])
            self.assertEqual(js_hd["newly_excepted_count"], 1)
            self.assertEqual([x["id"] for x in js_hd["newly_excepted"]], ["CVE-2026-1004"])
            self.assertEqual(js_hd["resolved_count"], 1)
            self.assertEqual([x["id"] for x in js_hd["resolved_sample"]], ["CVE-2026-1005"])
            self.assertIn("例外失效，重新列入", js_out["html"])
            self.assertIn("已設例外", js_out["html"])
            self.assertNotIn("缺少例外明細資料", js_out["html"])

            # 4) Legacy baseline missing excepted_keys -> must NOT guess & must show explicit notice
            legacy_base = dict(base_summary)
            legacy_base.pop("excepted_keys", None)
            legacy_base.pop("excepted_meta", None)
            legacy_base_path = os.path.join(tmp, "legacy_base_summary.json")
            with open(legacy_base_path, "w", encoding="utf-8") as f:
                json.dump(legacy_base, f, ensure_ascii=False)

            leg_backend = report_gen.build_per_host_diff(cur_summary, legacy_base_path)
            self.assertFalse(leg_backend["has_exception_diff"])
            leg_hd = leg_backend["matched"][0]
            self.assertFalse(leg_hd["has_exception_diff"])
            self.assertEqual(leg_hd["reentered_count"], 0)
            self.assertEqual(leg_hd["newly_excepted_count"], 0)
            self.assertEqual(leg_hd["reentered_from_exception"], [])
            self.assertEqual(leg_hd["newly_excepted"], [])
            # Without guessing, all 4 new active keys appear in added and both missing active keys in resolved
            self.assertEqual(leg_hd["added_count"], 4)
            self.assertEqual(leg_hd["resolved_count"], 2)

            leg_diff_out = os.path.join(tmp, "leg_diff_out")
            report_gen.cmd_diff(legacy_base_path, cur_sum_path, leg_diff_out)
            with open(os.path.join(leg_diff_out, "diff.html"), encoding="utf-8") as f:
                leg_diff_html = f.read()
            expected_msg = "基準或本次報告缺少例外明細資料，無法區分例外新增或失效造成的變動。"
            self.assertIn(expected_msg, leg_diff_html)

            leg_js_out = self._run_js_diff_in_node(cur_html, cur_summary, legacy_base)
            self.assertFalse(leg_js_out["diff"]["has_exception_diff"])
            self.assertEqual(leg_js_out["diff"]["matched"][0]["reentered_count"], 0)
            self.assertEqual(leg_js_out["diff"]["matched"][0]["newly_excepted_count"], 0)
            self.assertIn(expected_msg, leg_js_out["html"])


if __name__ == "__main__":
    unittest.main()
