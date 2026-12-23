#!/usr/bin/env python3
"""Unit tests for Batch 1: P1-2 (engine status/failures), P1-3 (exception expiry/status/coverage)."""
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
PACK_DIR = os.path.dirname(TESTS_DIR)
FIXTURES_DIR = os.path.join(TESTS_DIR, "fixtures")
SCANPACK_SH = os.path.join(PACK_DIR, "scanpack.sh")

if PACK_DIR not in sys.path:
    sys.path.insert(0, PACK_DIR)

import report_gen  # noqa: E402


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
            self.assertIn("host-alpha|CVE-2026-0001|curl", summary["active_keys"])

            # CVE-2026-0002: expires today (2026-12-23) -> STILL valid, hidden from active
            r2 = rows_by_cve[("host-alpha", "CVE-2026-0002")]
            self.assertTrue(r2["excepted"])
            self.assertFalse(r2["expired_exception"])
            self.assertNotIn("host-alpha|CVE-2026-0002|openssl", summary["active_keys"])

            # CVE-2026-0003: blank expires -> valid, hidden
            r3 = rows_by_cve[("host-alpha", "CVE-2026-0003")]
            self.assertTrue(r3["excepted"])
            self.assertNotIn("host-alpha|CVE-2026-0003|zlib1g", summary["active_keys"])

            # CVE-2026-0004: invalid date 2026-02-30 -> NOT excepted, invalid date flagged
            r4 = rows_by_cve[("host-alpha", "CVE-2026-0004")]
            self.assertFalse(r4["excepted"])
            self.assertTrue(r4["invalid_exception_date"])
            self.assertIn("host-alpha|CVE-2026-0004|libssl3", summary["active_keys"])

            # CVE-2026-0005: in_triage -> NOT excepted, stays active, flagged in_triage
            r5 = rows_by_cve[("host-alpha", "CVE-2026-0005")]
            self.assertFalse(r5["excepted"])
            self.assertTrue(r5["in_triage"])
            self.assertIn("host-alpha|CVE-2026-0005|ca-certificates", summary["active_keys"])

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

            self.assertEqual(summary["kpis"]["incomplete_targets"], 1)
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
            # host-beta has EOL=True and low non-fixable -> eol; corrupt grype output -> incomplete
            rt_beta_path = os.path.join(raw_dir, "host-beta-runtime.json")
            with open(rt_beta_path, encoding="utf-8") as f:
                rt_beta = json.load(f)
            rt_beta["eol"] = True
            with open(rt_beta_path, "w", encoding="utf-8") as f:
                json.dump(rt_beta, f)
            with open(os.path.join(raw_dir, "host-beta-grype.json"), "w", encoding="utf-8") as f:
                f.write("{corrupt")

            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-23")
            with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                data = _extract_embedded_data(f.read())
            cards = {c["name"]: c for c in data["target_cards"]}
            self.assertEqual(cards["host-alpha"]["level"], "crit")
            self.assertIn("掃描不完整", cards["host-alpha"]["label"])
            self.assertEqual(cards["host-beta"]["level"], "eol")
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
                'out=""; while [ "$#" -gt 0 ]; do if [ "$1" = "--output" ]; then out="$2"; shift 2; else shift; fi; done; printf "{\\"Results\\":[]}" > "$out"; exit 0',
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


if __name__ == "__main__":
    unittest.main()
