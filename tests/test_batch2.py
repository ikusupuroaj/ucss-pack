#!/usr/bin/env python3
"""Unit tests for Batch 2: P0-3 (source package deduplication, kernel separation, ecosystem normalization, schema_version 2)."""
import csv
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
PACK_DIR = os.path.dirname(TESTS_DIR)

if PACK_DIR not in sys.path:
    sys.path.insert(0, PACK_DIR)

import report_gen  # noqa: E402
import ubuntu_status  # noqa: E402
import web_console  # noqa: E402


def _make_test_ubuntu_db(tmp_dir: str, records: list) -> str:
    import io, tarfile
    tar_path = os.path.join(tmp_dir, "test_osv.tar")
    db_path = os.path.join(tmp_dir, "test_status.sqlite")
    with tarfile.open(tar_path, "w") as tf:
        for idx, rec in enumerate(records):
            raw_b = json.dumps(rec).encode("utf-8")
            ti = tarfile.TarInfo(f"osv/cve/2026/UBUNTU-TEST-{idx}.json")
            ti.size = len(raw_b)
            tf.addfile(ti, io.BytesIO(raw_b))
    ubuntu_status.update(db_path=db_path, from_tar=tar_path)
    return db_path


def _extract_embedded_data(html_text: str) -> dict:
    m = re.search(r"const DATA = (\{.*?\});\n", html_text, re.DOTALL)
    if not m:
        raise AssertionError("Could not find embedded const DATA in report.html")
    return json.loads(m.group(1).replace("<\\/", "</"))


def _extract_script_block(html_text: str) -> str:
    m = re.search(r"<script>\n(.*?)\n</script>", html_text, re.DOTALL)
    if not m:
        raise AssertionError("Could not find <script> block in report.html")
    return m.group(1)


def _write_minimal_host(
    rep_dir: str,
    name: str,
    *,
    kind: str = "host-collected",
    src: str = "",
    runtime: dict = None,
    trivy_vulns: list = None,
    trivy_results: list = None,
    grype_matches: list = None,
    osv_results: list = None,
    sbom_components: list = None,
):
    raw_dir = os.path.join(rep_dir, "raw")
    os.makedirs(raw_dir, exist_ok=True)
    targets_path = os.path.join(rep_dir, "targets.json")
    targets = []
    if os.path.exists(targets_path):
        with open(targets_path, encoding="utf-8") as f:
            targets = json.load(f)
    targets.append({"name": name, "kind": kind, "src": src})
    with open(targets_path, "w", encoding="utf-8") as f:
        json.dump(targets, f, ensure_ascii=False, indent=2)

    rt = {"target_uid": f"uid-{name}", "os_pretty": "Ubuntu 24.04.1 LTS", "eol": False}
    if runtime:
        rt.update(runtime)
    with open(os.path.join(raw_dir, f"{name}-runtime.json"), "w", encoding="utf-8") as f:
        json.dump(rt, f, ensure_ascii=False)

    with open(os.path.join(raw_dir, f"{name}-engines.json"), "w", encoding="utf-8") as f:
        json.dump({e: {"status": "ok", "exit_code": 0, "reason": ""} for e in ("trivy", "syft", "grype", "osv")}, f)

    results = trivy_results if trivy_results is not None else [
        {"Target": "var/lib/dpkg/status", "Type": "ubuntu", "Vulnerabilities": trivy_vulns or []}
    ]
    with open(os.path.join(raw_dir, f"{name}-trivy.json"), "w", encoding="utf-8") as f:
        json.dump({"SchemaVersion": 2, "ArtifactName": name, "Results": results}, f)

    with open(os.path.join(raw_dir, f"{name}.cdx.json"), "w", encoding="utf-8") as f:
        json.dump({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": sbom_components or []}, f)

    with open(os.path.join(raw_dir, f"{name}-grype.json"), "w", encoding="utf-8") as f:
        json.dump({"descriptor": {"name": "grype"}, "matches": grype_matches or []}, f)

    with open(os.path.join(raw_dir, f"{name}-osv.json"), "w", encoding="utf-8") as f:
        json.dump({"results": osv_results or []}, f)


class TestBatch2EcosystemAndSourceResolution(unittest.TestCase):
    """Ecosystem normalization, PURL/RPM/dpkg source resolution, PEP 503, and linux-signed/meta normalization."""

    def test_normalize_ecosystem(self):
        # deb
        for raw, purl in (
            ("ubuntu", ""),
            ("debian", ""),
            ("deb", ""),
            ("Ubuntu:24.04:LTS", ""),
            ("Debian:12", ""),
            ("os", "pkg:deb/ubuntu/curl@8.5.0"),
        ):
            self.assertEqual(report_gen.normalize_ecosystem(raw, purl), "deb", msg=f"{raw!r}, {purl!r}")

        # rpm
        for raw, purl in (
            ("redhat", ""),
            ("rocky", ""),
            ("alma", ""),
            ("centos", ""),
            ("oracle", ""),
            ("amazon", ""),
            ("suse", ""),
            ("rpm", ""),
            ("Red Hat", ""),
            ("Rocky Linux:9.4", ""),
            ("AlmaLinux:9", ""),
            ("", "pkg:rpm/rocky/kernel@5.14.0"),
        ):
            self.assertEqual(report_gen.normalize_ecosystem(raw, purl), "rpm", msg=f"{raw!r}, {purl!r}")

        # apk
        for raw, purl in (("alpine", ""), ("apk", ""), ("Alpine:v3.23", ""), ("", "pkg:apk/alpine/busybox@1.36")):
            self.assertEqual(report_gen.normalize_ecosystem(raw, purl), "apk")

        # pypi
        for raw, purl in (("pip", ""), ("poetry", ""), ("pipenv", ""), ("python-pkg", ""), ("python", ""), ("PyPI", ""), ("", "pkg:pypi/Django@4.2")):
            self.assertEqual(report_gen.normalize_ecosystem(raw, purl), "pypi")

        # npm
        for raw, purl in (("npm", ""), ("yarn", ""), ("pnpm", ""), ("node-pkg", ""), ("", "pkg:npm/lodash@4.17.21")):
            self.assertEqual(report_gen.normalize_ecosystem(raw, purl), "npm")

        # go
        for raw, purl in (("golang", ""), ("gomod", ""), ("go-module", ""), ("go", ""), ("", "pkg:golang/github.com/gin-gonic/gin@1.9.0")):
            self.assertEqual(report_gen.normalize_ecosystem(raw, purl), "go")

        # other
        self.assertEqual(report_gen.normalize_ecosystem("  RubyGems ", ""), "rubygems")
        self.assertEqual(report_gen.normalize_ecosystem("", ""), "unknown")

    def test_upstream_and_dpkg_status_parsing(self):
        # PURL upstream formats including literal '+' and RPM .src.rpm
        self.assertEqual(
            report_gen.parse_purl_upstream("pkg:deb/ubuntu/git-man@1:2.25.1-1ubuntu3.13?arch=all&upstream=git%401%3A2.25.1-1ubuntu3.13"),
            ("git", "1:2.25.1-1ubuntu3.13"),
        )
        self.assertEqual(
            report_gen.parse_purl_upstream("pkg:deb/ubuntu/libbrotli1@1.0.7-6ubuntu0.1+esm1?upstream=brotli@1.0.7-6ubuntu0.1+esm1"),
            ("brotli", "1.0.7-6ubuntu0.1+esm1"),
        )
        self.assertEqual(
            report_gen.parse_purl_upstream("pkg:rpm/rocky/kernel-core@5.14.0-741.37.1.el9_9?upstream=kernel-5.14.0-741.37.1.el9_9.src.rpm"),
            ("kernel", "5.14.0-741.37.1.el9_9"),
        )
        self.assertEqual(
            report_gen.parse_purl_upstream("pkg:deb/ubuntu/foo@1.0?upstream=foo-src%20(1.0-1ubuntu1)"),
            ("foo-src", "1.0-1ubuntu1"),
        )

        # dpkg/status priority & deinstall filtering
        with tempfile.TemporaryDirectory() as tmp:
            st_path = os.path.join(tmp, "status")
            with open(st_path, "w", encoding="utf-8") as f:
                f.write(
                    "Package: git-man\n"
                    "Status: install ok installed\n"
                    "Version: 1:2.25.1-1ubuntu3.13\n"
                    "Source: git (1:2.25.1-1ubuntu3.13)\n\n"
                    "Package: libfoo\n"
                    "Status: install ok installed\n"
                    "Version: 2.0-1\n"
                    "Source: foo\n\n"
                    "Package: standalone-pkg\n"
                    "Status: install ok installed\n"
                    "Version: 3.1-2\n\n"
                    "Package: removed-pkg\n"
                    "Status: deinstall ok config-files\n"
                    "Version: 1.0-1\n"
                    "Source: removed-src\n"
                )
            parsed = report_gen.parse_dpkg_status(st_path)
            self.assertEqual(parsed["by_pkg"]["git-man"], ("git", "1:2.25.1-1ubuntu3.13", "1:2.25.1-1ubuntu3.13"))
            self.assertEqual(parsed["by_pkg"]["libfoo"], ("foo", "2.0-1", "2.0-1"))
            self.assertEqual(parsed["by_pkg"]["standalone-pkg"], ("standalone-pkg", "3.1-2", "3.1-2"))
            self.assertNotIn("removed-pkg", parsed["by_pkg"])

    def test_pep503_and_linux_signed_meta_normalization(self):
        with tempfile.TemporaryDirectory() as tmp:
            rep_dir = os.path.join(tmp, "20261224-010000")
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            rootfs = os.path.join(tmp, "collected", "u20")
            os.makedirs(os.path.join(rootfs, "var", "lib", "dpkg"), exist_ok=True)
            with open(os.path.join(rootfs, "var", "lib", "dpkg", "status"), "w", encoding="utf-8") as f:
                f.write(
                    "Package: linux-image-5.4.0-1133-kvm\n"
                    "Status: install ok installed\n"
                    "Version: 5.4.0-1133.140\n"
                    "Source: linux-signed-kvm (5.4.0-1133.140)\n\n"
                    "Package: linux-modules-5.4.0-1133-kvm\n"
                    "Status: install ok installed\n"
                    "Version: 5.4.0-1133.140\n"
                    "Source: linux-kvm\n\n"
                    "Package: linux-image-kvm\n"
                    "Status: install ok installed\n"
                    "Version: 5.4.0.1133.129\n"
                    "Source: linux-meta-kvm\n"
                )

            _write_minimal_host(
                rep_dir,
                "u20",
                src=rootfs,
                runtime={"os_pretty": "Ubuntu 20.04.6 LTS", "kernel_running": "5.4.0-1133-kvm"},
                trivy_results=[
                    {
                        "Target": "var/lib/dpkg/status",
                        "Type": "ubuntu",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2026-31431",
                                "PkgName": "linux-image-5.4.0-1133-kvm",
                                "InstalledVersion": "5.4.0-1133.140",
                                "FixedVersion": "5.4.0-1146.155",
                                "Severity": "HIGH",
                            },
                            {
                                "VulnerabilityID": "CVE-2026-31431",
                                "PkgName": "linux-modules-5.4.0-1133-kvm",
                                "InstalledVersion": "5.4.0-1133.140",
                                "FixedVersion": "5.4.0-1146.155",
                                "Severity": "HIGH",
                            },
                            {
                                "VulnerabilityID": "CVE-2026-31431",
                                "PkgName": "linux-image-kvm",
                                "InstalledVersion": "5.4.0.1133.129",
                                "FixedVersion": "5.4.0-1146.155",
                                "Severity": "HIGH",
                            },
                        ],
                    },
                    {
                        "Target": "requirements.txt",
                        "Type": "pip",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2026-7001",
                                "PkgName": "Django",
                                "InstalledVersion": "4.2.30",
                                "FixedVersion": "5.2.19",
                                "Severity": "HIGH",
                            },
                            {
                                "VulnerabilityID": "CVE-2026-7002",
                                "PkgName": "ruamel.yaml",
                                "InstalledVersion": "0.17.0",
                                "FixedVersion": "0.18.0",
                                "Severity": "MEDIUM",
                            },
                        ],
                    },
                ],
                grype_matches=[
                    {
                        "vulnerability": {
                            "id": "CVE-2026-7001",
                            "severity": "High",
                            "fix": {"state": "fixed", "versions": ["5.2.19"]},
                        },
                        "artifact": {
                            "name": "django",
                            "version": "4.2.30",
                            "type": "python",
                            "purl": "pkg:pypi/django@4.2.30",
                        },
                    },
                    {
                        "vulnerability": {
                            "id": "CVE-2026-7002",
                            "severity": "Medium",
                            "fix": {"state": "fixed", "versions": ["0.18.0"]},
                        },
                        "artifact": {
                            "name": "ruamel-yaml",
                            "version": "0.17.0",
                            "type": "python",
                            "purl": "pkg:pypi/ruamel-yaml@0.17.0",
                        },
                    },
                ],
            )

            db_path = _make_test_ubuntu_db(tmp, [{
                "id": "UBUNTU-CVE-2026-31431",
                "upstream": ["CVE-2026-31431"],
                "modified": "2026-12-23T00:00:00Z",
                "severity": [{"type": "Ubuntu", "score": "high"}],
                "affected": [{
                    "package": {"ecosystem": "Ubuntu:Pro:20.04:LTS", "name": "linux-kvm"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.4.0-1146.155"}]}],
                    "ecosystem_specific": {"availability": "Available with Ubuntu Pro (Infra-only): https://ubuntu.com/pro"},
                }],
            }])
            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-24", ubuntu_db=db_path)
            with open(os.path.join(rep_dir, "summary.json"), encoding="utf-8") as f:
                summary = json.load(f)
            with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                data = _extract_embedded_data(f.read())

            self.assertEqual(summary["schema_version"], report_gen.SCHEMA_VERSION)
            # 1 linux-kvm CVE + 1 django CVE + 1 ruamel-yaml CVE = 3 active findings
            self.assertEqual(summary["kpis"]["active_findings"], 3)
            self.assertEqual(
                summary["active_keys"],
                [
                    "u20|CVE-2026-31431|deb|linux-kvm",
                    "u20|CVE-2026-7001|pypi|django",
                    "u20|CVE-2026-7002|pypi|ruamel-yaml",
                ],
            )
            rows_by_key = {(r["eco_group"], r["source_package"]): r for r in data["rows"]}
            krow = rows_by_key[("deb", "linux-kvm")]
            self.assertEqual(krow["package"], "linux-image-5.4.0-1133-kvm")
            self.assertEqual(krow["version"], "5.4.0-1133.140")
            self.assertEqual(krow["fixed_version"], "5.4.0-1146.155")
            self.assertTrue(krow["fixed"])
            self.assertEqual(len(krow["packages"]), 3)


class TestBatch2AcceptanceCriteria(unittest.TestCase):
    """Acceptance criteria #13, #14, #15, #17 and schema_version indexing."""

    def test_acceptance_13_schema_mismatch_prevents_fake_diff(self):
        with tempfile.TemporaryDirectory() as tmp:
            reports_root = os.path.join(tmp, "reports")
            old_dir = os.path.join(reports_root, "20261220-001000")
            cur_dir = os.path.join(reports_root, "20261224-001125")
            os.makedirs(old_dir, exist_ok=True)
            old_summary = {
                "generated_at": "2026-12-20 00:10:00 CST (+0800)",
                "report_dir": "20261220-001000",
                "targets": ["u24"],
                "target_meta": {"u24": {"target_uid": "uid-u24", "kind": "host-collected"}},
                "active_keys": ["u24|CVE-2026-0001|curl", "u24|CVE-2026-9999|old-pkg"],
                "excepted_keys": [],
                "key_meta": {
                    "u24|CVE-2026-0001|curl": {"target": "u24", "id": "CVE-2026-0001", "package": "curl", "severity": "HIGH", "fixed": True},
                    "u24|CVE-2026-9999|old-pkg": {"target": "u24", "id": "CVE-2026-9999", "package": "old-pkg", "severity": "LOW", "fixed": False},
                },
            }
            old_sum_path = os.path.join(old_dir, "summary.json")
            with open(old_sum_path, "w", encoding="utf-8") as f:
                json.dump(old_summary, f, ensure_ascii=False)

            _write_minimal_host(
                cur_dir,
                "u24",
                trivy_vulns=[
                    {"VulnerabilityID": "CVE-2026-0001", "PkgName": "curl", "InstalledVersion": "8.5.0-1", "FixedVersion": "8.5.0-2", "Severity": "HIGH"},
                ],
            )
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            report_gen.cmd_report(cur_dir, exc_path, prev_source=reports_root, today_str="2026-12-24")
            cur_sum_path = os.path.join(cur_dir, "summary.json")
            with open(cur_sum_path, encoding="utf-8") as f:
                cur_summary = json.load(f)
            with open(os.path.join(cur_dir, "report.html"), encoding="utf-8") as f:
                cur_html = f.read()

            # 1) build_per_host_diff with file and with dir
            d_file = report_gen.build_per_host_diff(cur_summary, old_sum_path)
            self.assertTrue(d_file["schema_mismatch"])
            self.assertEqual(d_file["matched"], [])
            self.assertIn("計算方式已更新，請以新版重新掃描作為基準", d_file["schema_mismatch_message"])

            d_dir = report_gen.build_per_host_diff(cur_summary, reports_root)
            self.assertTrue(d_dir["schema_mismatch"])
            self.assertEqual(d_dir["matched"], [])

            # Embedded report.html Tab 5 also carries mismatch
            rep_data = _extract_embedded_data(cur_html)
            self.assertTrue(rep_data["diff_schema_mismatch"])
            self.assertEqual(rep_data["host_diffs"], [])

            # 2) cmd_diff
            diff_out = os.path.join(tmp, "diff_out")
            report_gen.cmd_diff(old_sum_path, cur_sum_path, diff_out)
            with open(os.path.join(diff_out, "diff.html"), encoding="utf-8") as f:
                diff_html = f.read()
            self.assertIn("計算方式已更新，請以新版重新掃描作為基準", diff_html)
            self.assertNotIn("已解決", diff_html)
            with open(os.path.join(diff_out, "diff.csv"), encoding="utf-8-sig", newline="") as f:
                diff_csv_rows = list(csv.DictReader(f))
            self.assertEqual(diff_csv_rows, [])

            # 3) Frontend JS computeHostDiffs & renderDiffList via Node
            node_bin = shutil.which("node")
            self.assertIsNotNone(node_bin)
            script_src = _extract_script_block(cur_html)
            js_chk = os.path.join(tmp, "check_syntax.js")
            with open(js_chk, "w", encoding="utf-8") as f:
                f.write(script_src)
            self.assertEqual(subprocess.run([node_bin, "--check", js_chk], capture_output=True, text=True).returncode, 0)

            start_idx = script_src.find("function summaryHasEngines(")
            end_idx = script_src.find("if (window.location.protocol !== 'file:')")
            diff_funcs = script_src[start_idx:end_idx]
            harness = f"""
const _mkEl = () => ({{ textContent: '', innerHTML: '', value: '', style: {{}} }});
const diffBox = _mkEl();
const diffSelect = _mkEl();
const diffEng = _mkEl();
const diffFile = _mkEl();
const diffCurWrap = _mkEl();
const diffCurFile = _mkEl();
const diffReset = _mkEl();
const diffStatus = _mkEl();
const DEFAULT_DIFF_EMPTY = 'EMPTY';
let cachedCurSummary = null;
let selectedBaseDoc = null;
let selectedBaseLabel = '';
const DATA = {json.dumps(rep_data, ensure_ascii=False)};
const esc = s => String(s ?? '').replace(/[&<>\"']/g, c => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]));
{diff_funcs}
const curDoc = {json.dumps(cur_summary, ensure_ascii=False)};
const prevDoc = {json.dumps(old_summary, ensure_ascii=False)};
const res = computeHostDiffs(curDoc, prevDoc, '');
applyBaselineSummary(prevDoc, '20261220-001000', curDoc);
console.log(JSON.stringify({{ diff: res, status: diffStatus.textContent, html: diffBox.innerHTML }}));
"""
            js_run = os.path.join(tmp, "run_diff.js")
            with open(js_run, "w", encoding="utf-8") as f:
                f.write(harness)
            proc = subprocess.run([node_bin, js_run], capture_output=True, text=True, check=True)
            out = json.loads(proc.stdout)
            self.assertTrue(out["diff"]["schema_mismatch"])
            self.assertEqual(out["diff"]["matched"], [])
            self.assertIn("計算方式已更新，請以新版重新掃描作為基準", out["html"])
            self.assertIn("計算方式已更新，請以新版重新掃描作為基準", out["status"])

            # 4) index.json & web_console list_reports() include schema_version
            idx_path = os.path.join(reports_root, "index.json")
            with open(idx_path, encoding="utf-8") as f:
                idx_entries = json.load(f)
            by_dir = {e["dir"]: e for e in idx_entries}
            self.assertEqual(by_dir["20261224-001125"]["schema_version"], report_gen.SCHEMA_VERSION)
            self.assertEqual(by_dir["20261220-001000"]["schema_version"], 1)

            ctx = web_console.ConsoleContext(root_dir=Path(tmp), bind="127.0.0.1", port=8080, token=None)
            listed = {r["dir"]: r for r in ctx.list_reports()}
            self.assertEqual(listed["20261224-001125"]["schema_version"], report_gen.SCHEMA_VERSION)
            self.assertEqual(listed["20261220-001000"]["schema_version"], 1)

            # Fallback scan without index.json also preserves schema_version
            os.remove(idx_path)
            listed_fallback = {r["dir"]: r for r in ctx.list_reports()}
            self.assertEqual(listed_fallback["20261224-001125"]["schema_version"], report_gen.SCHEMA_VERSION)
            self.assertEqual(listed_fallback["20261220-001000"]["schema_version"], 1)

    def test_acceptance_14_kernel_separation_and_reboot_required(self):
        with tempfile.TemporaryDirectory() as tmp:
            rep_dir = os.path.join(tmp, "20261224-020000")
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            rootfs = os.path.join(tmp, "collected", "u24")
            os.makedirs(os.path.join(rootfs, "var", "lib", "dpkg"), exist_ok=True)
            with open(os.path.join(rootfs, "var", "lib", "dpkg", "status"), "w", encoding="utf-8") as f:
                f.write(
                    "Package: linux-image-6.8.0-163-generic\nStatus: install ok installed\nVersion: 6.8.0-163.167\nSource: linux\n\n"
                    "Package: linux-headers-6.8.0-163\nStatus: install ok installed\nVersion: 6.8.0-163.167\nSource: linux\n\n"
                    "Package: linux-image-6.8.0-155-generic\nStatus: install ok installed\nVersion: 6.8.0-155.157\nSource: linux\n\n"
                    "Package: linux-image-6.8.0-170-generic\nStatus: install ok installed\nVersion: 6.8.0-170.174\nSource: linux\n\n"
                    "Package: linux-libc-dev\nStatus: install ok installed\nVersion: 6.8.0-163.167\nSource: linux\n"
                )

            _write_minimal_host(
                rep_dir,
                "u24",
                src=rootfs,
                runtime={"os_pretty": "Ubuntu 24.04.1 LTS", "kernel_running": "6.8.0-163-generic", "reboot_required": False},
                trivy_vulns=[
                    {"VulnerabilityID": "CVE-2026-8001", "PkgName": "linux-image-6.8.0-163-generic", "InstalledVersion": "6.8.0-163.167", "FixedVersion": "", "Severity": "HIGH"},
                    {"VulnerabilityID": "CVE-2026-8001", "PkgName": "linux-headers-6.8.0-163", "InstalledVersion": "6.8.0-163.167", "FixedVersion": "", "Severity": "HIGH"},
                    {"VulnerabilityID": "CVE-2026-8002", "PkgName": "linux-image-6.8.0-155-generic", "InstalledVersion": "6.8.0-155.157", "FixedVersion": "6.8.0-156.158", "Severity": "CRITICAL"},
                    {"VulnerabilityID": "CVE-2026-8003", "PkgName": "linux-image-6.8.0-170-generic", "InstalledVersion": "6.8.0-170.174", "FixedVersion": "", "Severity": "LOW"},
                    {"VulnerabilityID": "CVE-2026-8004", "PkgName": "linux-libc-dev", "InstalledVersion": "6.8.0-163.167", "FixedVersion": "", "Severity": "MEDIUM"},
                ],
            )
            # Host without uname -r (N/A) -> all kernel packages kept as running & card warns
            _write_minimal_host(
                rep_dir,
                "u24-no-uname",
                runtime={"os_pretty": "Ubuntu 24.04.1 LTS", "kernel_running": "N/A", "reboot_required": False},
                trivy_vulns=[
                    {"VulnerabilityID": "CVE-2026-8002", "PkgName": "linux-image-6.8.0-155-generic", "InstalledVersion": "6.8.0-155.157", "FixedVersion": "", "Severity": "HIGH"},
                ],
            )
            # Container image -> versioned kernel packages excluded as container_kernel, no kernel_unknown
            _write_minimal_host(
                rep_dir,
                "u24-img",
                kind="container-tar",
                runtime={"os_pretty": "容器映像 (.tar)", "kernel_running": "N/A", "reboot_required": False},
                trivy_vulns=[
                    {"VulnerabilityID": "CVE-2026-8002", "PkgName": "linux-image-6.8.0-155-generic", "InstalledVersion": "6.8.0-155.157", "FixedVersion": "", "Severity": "LOW"},
                ],
            )

            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-24")
            with open(os.path.join(rep_dir, "summary.json"), encoding="utf-8") as f:
                summary = json.load(f)
            with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                html_text = f.read()
            data = _extract_embedded_data(html_text)

            # u24 active: CVE-2026-8001 (running kernel) + CVE-2026-8004 (linux-libc-dev normal) = 2
            # u24-no-uname active: 1, u24-img active: 0 (versioned kernel excluded) -> total 3
            self.assertEqual(summary["kpis"]["active_findings"], 3)
            # u24 other_kernel: CVE-2026-8002 (6.8.0-155) + CVE-2026-8003 (6.8.0-170) = 2
            # u24-img container_kernel: CVE-2026-8002 (6.8.0-155) = 1 -> total 3
            self.assertEqual(summary["kpis"]["other_kernel"], 3)
            self.assertNotIn("u24|CVE-2026-8002|deb|linux", summary["active_keys"])
            self.assertNotIn("u24|CVE-2026-8003|deb|linux", summary["active_keys"])
            self.assertIn("u24|CVE-2026-8001|deb|linux", summary["active_keys"])
            self.assertIn("u24|CVE-2026-8004|deb|linux", summary["active_keys"])

            cards = {c["name"]: c for c in data["target_cards"]}
            self.assertTrue(cards["u24"]["reboot_required"])
            self.assertIn("linux-image-6.8.0-170-generic", cards["u24"]["reboot_pkgs"])
            self.assertEqual(cards["u24"]["other_kernel_count"], 2)
            self.assertIn("linux-image-6.8.0-155-generic", cards["u24"]["other_kernels"])
            self.assertFalse(cards["u24"]["kernel_unknown"])

            self.assertTrue(cards["u24-no-uname"]["kernel_unknown"])
            self.assertFalse(cards["u24-img"]["kernel_unknown"])
            self.assertFalse(cards["u24-img"]["reboot_required"])
            self.assertEqual(cards["u24-img"]["other_kernel_count"], 1)
            self.assertIn("linux-image-6.8.0-155-generic", cards["u24-img"]["other_kernels"])
            self.assertIn("無法判斷執行中核心", html_text)
            self.assertIn("其他已安裝核心", html_text)
            self.assertIn("容器使用主機核心", html_text)

            with open(os.path.join(rep_dir, "findings.csv"), encoding="utf-8-sig", newline="") as f:
                csv_rows = list(csv.DictReader(f))
            u24_csv = {(r["CVE/ID"], r["KernelState"]): r for r in csv_rows if r["Target"] == "u24"}
            self.assertIn(("CVE-2026-8001", "running"), u24_csv)
            self.assertIn(("CVE-2026-8004", "normal"), u24_csv)
            self.assertIn(("CVE-2026-8002", "other_kernel"), u24_csv)
            self.assertIn(("CVE-2026-8003", "other_kernel"), u24_csv)
            u24_img_csv = {(r["CVE/ID"], r["KernelState"]): r for r in csv_rows if r["Target"] == "u24-img"}
            self.assertIn(("CVE-2026-8002", "container_kernel"), u24_img_csv)

    def test_acceptance_15_same_name_deb_and_pypi_never_merge(self):
        with tempfile.TemporaryDirectory() as tmp:
            rep_dir = os.path.join(tmp, "20261224-030000")
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            _write_minimal_host(
                rep_dir,
                "mixed-host",
                trivy_results=[
                    {
                        "Target": "var/lib/dpkg/status",
                        "Type": "ubuntu",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2026-9001",
                                "PkgName": "jinja2",
                                "InstalledVersion": "3.1.2-1ubuntu1",
                                "FixedVersion": "3.1.2-1ubuntu1.1",
                                "Severity": "HIGH",
                            },
                        ],
                    },
                    {
                        "Target": "app/requirements.txt",
                        "Type": "pip",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2026-9001",
                                "PkgName": "jinja2",
                                "InstalledVersion": "3.1.2",
                                "FixedVersion": "",
                                "Severity": "HIGH",
                            },
                        ],
                    },
                ],
            )
            db_path = _make_test_ubuntu_db(tmp, [{
                "id": "UBUNTU-CVE-2026-9001",
                "upstream": ["CVE-2026-9001"],
                "modified": "2026-12-23T00:00:00Z",
                "severity": [{"type": "Ubuntu", "score": "high"}],
                "affected": [{
                    "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "jinja2"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.1.2-1ubuntu1.1"}]}],
                    "ecosystem_specific": {"availability": "No subscription required"},
                }],
            }])
            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-24", ubuntu_db=db_path)
            with open(os.path.join(rep_dir, "summary.json"), encoding="utf-8") as f:
                summary = json.load(f)
            self.assertEqual(summary["kpis"]["active_findings"], 2)
            self.assertEqual(
                summary["active_keys"],
                [
                    "mixed-host|CVE-2026-9001|deb|jinja2",
                    "mixed-host|CVE-2026-9001|pypi|jinja2",
                ],
            )
            self.assertTrue(summary["key_meta"]["mixed-host|CVE-2026-9001|deb|jinja2"]["fixed"])
            self.assertFalse(summary["key_meta"]["mixed-host|CVE-2026-9001|pypi|jinja2"]["fixed"])

    def test_acceptance_17_source_merge_and_partial_exception_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            rep_dir = os.path.join(tmp, "20261224-040000")
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({
                    "exceptions": [
                        {
                            "id": "CVE-2025-48384",
                            "target": "u20",
                            "package": "git-man",
                            "reason": "manual pages only",
                            "expires": "",
                            "status": "risk_accepted",
                        }
                    ]
                }, f)

            rootfs = os.path.join(tmp, "collected", "u20")
            os.makedirs(os.path.join(rootfs, "var", "lib", "dpkg"), exist_ok=True)
            with open(os.path.join(rootfs, "var", "lib", "dpkg", "status"), "w", encoding="utf-8") as f:
                f.write(
                    "Package: git\nStatus: install ok installed\nVersion: 1:2.25.1-1ubuntu3.13\n\n"
                    "Package: git-man\nStatus: install ok installed\nVersion: 1:2.25.1-1ubuntu3.13\nSource: git (1:2.25.1-1ubuntu3.13)\n"
                )

            _write_minimal_host(
                rep_dir,
                "u20",
                src=rootfs,
                runtime={"os_pretty": "Ubuntu 20.04.6 LTS", "kernel_running": "5.4.0-1133-kvm"},
                trivy_vulns=[
                    {
                        "VulnerabilityID": "CVE-2025-48384",
                        "PkgName": "git",
                        "InstalledVersion": "1:2.25.1-1ubuntu3.13",
                        "FixedVersion": "1:2.25.1-1ubuntu3.14",
                        "Severity": "HIGH",
                    },
                    {
                        "VulnerabilityID": "CVE-2025-48384",
                        "PkgName": "git-man",
                        "InstalledVersion": "1:2.25.1-1ubuntu3.13",
                        "FixedVersion": "1:2.25.1-1ubuntu3.14",
                        "Severity": "HIGH",
                    },
                ],
            )
            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-24")
            with open(os.path.join(rep_dir, "summary.json"), encoding="utf-8") as f:
                summary = json.load(f)
            with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                html_text = f.read()
            data = _extract_embedded_data(html_text)

            self.assertEqual(summary["kpis"]["active_findings"], 1)
            self.assertEqual(summary["kpis"]["excepted_count"], 0)
            self.assertEqual(summary["active_keys"], ["u20|CVE-2025-48384|deb|git"])
            row = data["rows"][0]
            self.assertFalse(row["excepted"])
            self.assertIn("git-man", row["partial_exception"])
            self.assertEqual(row["source_package"], "git")
            self.assertEqual(row["package"], "git")
            self.assertEqual([p["name"] for p in row["packages"]], ["git", "git-man"])
            self.assertIn("部分套用例外：git-man", html_text)
            self.assertIn('data-pkg="${esc(r.source_package || r.package)}"', html_text)

            with open(os.path.join(rep_dir, "findings.csv"), encoding="utf-8-sig", newline="") as f:
                csv_rows = list(csv.DictReader(f))
            self.assertEqual(len(csv_rows), 1)
            self.assertEqual(csv_rows[0]["SourcePackage"], "git")
            self.assertEqual(csv_rows[0]["KernelState"], "normal")
            self.assertIn("git@1:2.25.1-1ubuntu3.13", csv_rows[0]["AffectedPackages"])
            self.assertIn("git-man@1:2.25.1-1ubuntu3.13", csv_rows[0]["AffectedPackages"])

            # Now except source package "git" -> hidden
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({
                    "exceptions": [
                        {"id": "CVE-2025-48384", "target": "u20", "package": "git", "expires": "", "status": "risk_accepted"}
                    ]
                }, f)
            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-24")
            with open(os.path.join(rep_dir, "summary.json"), encoding="utf-8") as f:
                summary2 = json.load(f)
            self.assertEqual(summary2["kpis"]["active_findings"], 0)
            self.assertEqual(summary2["kpis"]["excepted_count"], 1)
            self.assertEqual(summary2["excepted_keys"], ["u20|CVE-2025-48384|deb|git"])


class TestBatch2FixesAndEdgeCases(unittest.TestCase):
    """Regression & verification tests for Batch 2 5-point fixes."""

    def test_parse_kernel_pkg_name_hwe_cloud_and_acceptance_scenario(self):
        # Versioned HWE / Cloud / generic / unsigned / kvm packages
        cases = {
            "linux-hwe-6.8-headers-6.8.0-40": ("6.8.0-40", "", False),
            "linux-hwe-5.15-tools-5.15.0-100": ("5.15.0-100", "", False),
            "linux-aws-6.8-headers-6.8.0-1021": ("6.8.0-1021", "aws", False),
            "linux-azure-6.8-headers-6.8.0-1010": ("6.8.0-1010", "azure", False),
            "linux-image-6.8.0-40-generic": ("6.8.0-40", "generic", True),
            "linux-image-unsigned-6.8.0-40-generic": ("6.8.0-40", "generic", True),
            "linux-modules-6.8.0-40-generic": ("6.8.0-40", "generic", False),
            "linux-headers-6.8.0-40-generic": ("6.8.0-40", "generic", False),
            "linux-headers-6.8.0-40": ("6.8.0-40", "", False),
            "linux-tools-6.8.0-40-generic": ("6.8.0-40", "generic", False),
            "linux-kvm-headers-5.4.0-1133": ("5.4.0-1133", "kvm", False),
            "linux-cloud-tools-6.8.0-40-generic": ("6.8.0-40", "generic", False),
            "linux-cloud-tools-6.8.0-40": ("6.8.0-40", "", False),
            "linux-buildinfo-6.8.0-40-generic": ("6.8.0-40", "generic", False),
        }
        for pkg, (exp_ver, exp_flavor, exp_is_img) in cases.items():
            parsed = report_gen.parse_kernel_pkg_name(pkg)
            self.assertIsNotNone(parsed, msg=f"Expected non-None for {pkg}")
            self.assertEqual(parsed["ver"], exp_ver, msg=pkg)
            self.assertEqual(parsed["flavor"], exp_flavor, msg=pkg)
            self.assertEqual(parsed["is_image"], exp_is_img, msg=pkg)

        # Non-versioned kernel-related packages must return None
        for non_k in (
            "linux-libc-dev",
            "linux-tools-common",
            "linux-base",
            "linux-firmware",
            "linux-generic",
            "linux-headers-generic",
            "linux-image-generic",
        ):
            self.assertIsNone(report_gen.parse_kernel_pkg_name(non_k), msg=f"Expected None for {non_k}")

        # Full scenario: running 6.8.0-60-generic, old 6.8.0-40 image + hwe-6.8 headers -> 0 active, only in other_kernel
        with tempfile.TemporaryDirectory() as tmp:
            rep_dir = os.path.join(tmp, "20261224-050000")
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)
            rootfs = os.path.join(tmp, "collected", "u22-hwe")
            os.makedirs(os.path.join(rootfs, "var", "lib", "dpkg"), exist_ok=True)
            with open(os.path.join(rootfs, "var", "lib", "dpkg", "status"), "w", encoding="utf-8") as f:
                f.write(
                    "Package: linux-image-6.8.0-60-generic\nStatus: install ok installed\nVersion: 6.8.0-60.63\nSource: linux-signed-hwe-6.8\n\n"
                    "Package: linux-image-6.8.0-40-generic\nStatus: install ok installed\nVersion: 6.8.0-40.40\nSource: linux-signed-hwe-6.8\n\n"
                    "Package: linux-hwe-6.8-headers-6.8.0-40\nStatus: install ok installed\nVersion: 6.8.0-40.40\nSource: linux-hwe-6.8\n"
                )
            _write_minimal_host(
                rep_dir,
                "u22-hwe",
                src=rootfs,
                runtime={"os_pretty": "Ubuntu 22.04.5 LTS", "kernel_running": "6.8.0-60-generic", "reboot_required": False},
                trivy_vulns=[
                    {
                        "VulnerabilityID": "CVE-2026-41001",
                        "PkgName": "linux-image-6.8.0-40-generic",
                        "InstalledVersion": "6.8.0-40.40",
                        "FixedVersion": "6.8.0-50.50",
                        "Severity": "HIGH",
                    },
                    {
                        "VulnerabilityID": "CVE-2026-41001",
                        "PkgName": "linux-hwe-6.8-headers-6.8.0-40",
                        "InstalledVersion": "6.8.0-40.40",
                        "FixedVersion": "6.8.0-50.50",
                        "Severity": "HIGH",
                    },
                ],
            )
            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-24")
            with open(os.path.join(rep_dir, "summary.json"), encoding="utf-8") as f:
                summary = json.load(f)
            with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                html_text = f.read()
            data = _extract_embedded_data(html_text)

            self.assertEqual(summary["kpis"]["active_findings"], 0)
            self.assertEqual(summary["kpis"]["other_kernel"], 1)
            card = data["target_cards"][0]
            self.assertFalse(card["reboot_required"])
            self.assertEqual(card["other_kernel_count"], 1)
            self.assertIn("linux-image-6.8.0-40-generic", card["other_kernels"])
            self.assertIn("linux-hwe-6.8-headers-6.8.0-40", card["other_kernels"])
            self.assertIn("其他已安裝核心", html_text)

    def test_kernel_unknown_only_when_uname_missing_or_ubuntu_unparseable(self):
        with tempfile.TemporaryDirectory() as tmp:
            rep_dir = os.path.join(tmp, "20261224-060000")
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            _write_minimal_host(
                rep_dir, "rocky9",
                runtime={"os_pretty": "Rocky Linux 9.4 (Blue Onyx)", "kernel_running": "5.14.0-741.37.1.el9_9.x86_64"},
                trivy_results=[{"Target": "var/lib/rpm", "Type": "rocky", "Vulnerabilities": []}],
            )
            _write_minimal_host(
                rep_dir, "alpine3",
                runtime={"os_pretty": "Alpine Linux v3.23", "kernel_running": "6.18.70-0-virt"},
                trivy_results=[{"Target": "lib/apk/db/installed", "Type": "alpine", "Vulnerabilities": []}],
            )
            _write_minimal_host(
                rep_dir, "rocky-missing",
                runtime={"os_pretty": "Rocky Linux 9.4", "kernel_running": "N/A"},
                trivy_results=[{"Target": "var/lib/rpm", "Type": "rocky", "Vulnerabilities": []}],
            )
            _write_minimal_host(
                rep_dir, "ubuntu-missing",
                runtime={"os_pretty": "Ubuntu 24.04.1 LTS", "kernel_running": ""},
            )
            _write_minimal_host(
                rep_dir, "ubuntu-unparseable",
                runtime={"os_pretty": "Ubuntu 24.04.1 LTS", "kernel_running": "custom-nonstandard-kernel"},
            )
            _write_minimal_host(
                rep_dir, "ubuntu-ok",
                runtime={"os_pretty": "Ubuntu 24.04.1 LTS", "kernel_running": "6.8.0-60-generic"},
            )

            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-24")
            with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                data = _extract_embedded_data(f.read())
            cards = {c["name"]: c for c in data["target_cards"]}

            self.assertFalse(cards["rocky9"]["kernel_unknown"])
            self.assertFalse(cards["alpine3"]["kernel_unknown"])
            self.assertTrue(cards["rocky-missing"]["kernel_unknown"])
            self.assertTrue(cards["ubuntu-missing"]["kernel_unknown"])
            self.assertTrue(cards["ubuntu-unparseable"]["kernel_unknown"])
            self.assertFalse(cards["ubuntu-ok"]["kernel_unknown"])

    def test_reboot_required_requires_newer_linux_image(self):
        with tempfile.TemporaryDirectory() as tmp:
            rep_dir = os.path.join(tmp, "20261224-070000")
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            # Host 1: only newer headers/tools/modules -> reboot_required MUST be False
            rootfs1 = os.path.join(tmp, "collected", "u24-hdr-only")
            os.makedirs(os.path.join(rootfs1, "var", "lib", "dpkg"), exist_ok=True)
            with open(os.path.join(rootfs1, "var", "lib", "dpkg", "status"), "w", encoding="utf-8") as f:
                f.write(
                    "Package: linux-image-6.8.0-60-generic\nStatus: install ok installed\nVersion: 6.8.0-60.63\n\n"
                    "Package: linux-headers-6.8.0-70\nStatus: install ok installed\nVersion: 6.8.0-70.70\n\n"
                    "Package: linux-headers-6.8.0-70-generic\nStatus: install ok installed\nVersion: 6.8.0-70.70\n\n"
                    "Package: linux-tools-6.8.0-70-generic\nStatus: install ok installed\nVersion: 6.8.0-70.70\n\n"
                    "Package: linux-modules-6.8.0-70-generic\nStatus: install ok installed\nVersion: 6.8.0-70.70\n"
                )
            _write_minimal_host(
                rep_dir, "u24-hdr-only", src=rootfs1,
                runtime={"os_pretty": "Ubuntu 24.04.1 LTS", "kernel_running": "6.8.0-60-generic", "reboot_required": False},
            )

            # Host 2: newer linux-image-unsigned -> reboot_required MUST be True
            rootfs2 = os.path.join(tmp, "collected", "u24-new-img")
            os.makedirs(os.path.join(rootfs2, "var", "lib", "dpkg"), exist_ok=True)
            with open(os.path.join(rootfs2, "var", "lib", "dpkg", "status"), "w", encoding="utf-8") as f:
                f.write(
                    "Package: linux-image-6.8.0-60-generic\nStatus: install ok installed\nVersion: 6.8.0-60.63\n\n"
                    "Package: linux-image-unsigned-6.8.0-70-generic\nStatus: install ok installed\nVersion: 6.8.0-70.70\n"
                )
            _write_minimal_host(
                rep_dir, "u24-new-img", src=rootfs2,
                runtime={"os_pretty": "Ubuntu 24.04.1 LTS", "kernel_running": "6.8.0-60-generic", "reboot_required": False},
            )

            # Host 3: /var/run/reboot-required flag already True without newer kernel -> stays True
            _write_minimal_host(
                rep_dir, "u24-flag",
                runtime={"os_pretty": "Ubuntu 24.04.1 LTS", "kernel_running": "6.8.0-60-generic", "reboot_required": True},
            )

            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-24")
            with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                data = _extract_embedded_data(f.read())
            cards = {c["name"]: c for c in data["target_cards"]}

            self.assertFalse(cards["u24-hdr-only"]["reboot_required"])
            self.assertEqual(cards["u24-hdr-only"]["reboot_pkgs"], [])
            self.assertIn("linux-headers-6.8.0-70", cards["u24-hdr-only"]["other_kernels"])

            self.assertTrue(cards["u24-new-img"]["reboot_required"])
            self.assertIn("linux-image-unsigned-6.8.0-70-generic", cards["u24-new-img"]["reboot_pkgs"])

            self.assertTrue(cards["u24-flag"]["reboot_required"])

    def test_mixed_schema_per_host_diff_backend_and_frontend(self):
        with tempfile.TemporaryDirectory() as tmp:
            reports_root = os.path.join(tmp, "reports")
            v1_dir = os.path.join(reports_root, "20261220-001000")
            v2_dir = os.path.join(reports_root, "20261222-001000")
            cur_dir = os.path.join(reports_root, "20261224-001000")
            os.makedirs(v1_dir, exist_ok=True)
            os.makedirs(v2_dir, exist_ok=True)

            # host-a latest baseline is v1 (no schema_version)
            with open(os.path.join(v1_dir, "summary.json"), "w", encoding="utf-8") as f:
                json.dump({
                    "generated_at": "2026-12-20 00:10:00 CST (+0800)",
                    "report_dir": "20261220-001000",
                    "targets": ["host-a"],
                    "target_meta": {"host-a": {"target_uid": "uid-host-a", "kind": "host-collected"}},
                    "active_keys": ["host-a|CVE-2026-1111|curl"],
                    "excepted_keys": [],
                    "key_meta": {
                        "host-a|CVE-2026-1111|curl": {"target": "host-a", "id": "CVE-2026-1111", "package": "curl", "severity": "HIGH", "fixed": True},
                    },
                }, f, ensure_ascii=False)

            # host-b latest baseline is current schema_version
            with open(os.path.join(v2_dir, "summary.json"), "w", encoding="utf-8") as f:
                json.dump({
                    "schema_version": report_gen.SCHEMA_VERSION,
                    "generated_at": "2026-12-22 00:10:00 CST (+0800)",
                    "report_dir": "20261222-001000",
                    "targets": ["host-b"],
                    "target_meta": {"host-b": {"target_uid": "uid-host-b", "kind": "host-collected"}},
                    "packages": {"host-b": {"curl": "8.5.0-1", "openssl": "3.0.2-1"}},
                    "active_keys": [
                        "host-b|CVE-2026-0001|deb|curl",
                        "host-b|CVE-2026-0002|deb|openssl",
                    ],
                    "excepted_keys": [],
                    "key_meta": {
                        "host-b|CVE-2026-0001|deb|curl": {
                            "target": "host-b", "id": "CVE-2026-0001", "eco_group": "deb", "source_package": "curl",
                            "package": "curl", "severity": "HIGH", "fixed": True, "engines": ["trivy"],
                        },
                        "host-b|CVE-2026-0002|deb|openssl": {
                            "target": "host-b", "id": "CVE-2026-0002", "eco_group": "deb", "source_package": "openssl",
                            "package": "openssl", "severity": "CRITICAL", "fixed": True, "engines": ["trivy"],
                        },
                    },
                }, f, ensure_ascii=False)

            # Current scan has both host-a and host-b
            _write_minimal_host(
                cur_dir, "host-a",
                trivy_vulns=[{"VulnerabilityID": "CVE-2026-1111", "PkgName": "curl", "InstalledVersion": "8.5.0-1", "FixedVersion": "8.5.0-2", "Severity": "HIGH"}],
            )
            _write_minimal_host(
                cur_dir, "host-b",
                trivy_vulns=[
                    {"VulnerabilityID": "CVE-2026-0001", "PkgName": "curl", "InstalledVersion": "8.5.0-1", "FixedVersion": "8.5.0-2", "Severity": "HIGH"},
                    {"VulnerabilityID": "CVE-2026-0003", "PkgName": "zlib1g", "InstalledVersion": "1:1.3-1", "FixedVersion": "1:1.3-2", "Severity": "HIGH"},
                ],
                sbom_components=[
                    {"type": "library", "name": "curl", "version": "8.5.0-1", "purl": "pkg:deb/ubuntu/curl@8.5.0-1"},
                    {"type": "library", "name": "openssl", "version": "3.0.2-2", "purl": "pkg:deb/ubuntu/openssl@3.0.2-2"},
                ],
            )
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            report_gen.cmd_report(cur_dir, exc_path, prev_source=reports_root, today_str="2026-12-24")
            with open(os.path.join(cur_dir, "summary.json"), encoding="utf-8") as f:
                cur_summary = json.load(f)
            with open(os.path.join(cur_dir, "report.html"), encoding="utf-8") as f:
                cur_html = f.read()

            diff_res = report_gen.build_per_host_diff(cur_summary, reports_root)
            self.assertFalse(diff_res["schema_mismatch"])
            by_host = {h["target"]: h for h in diff_res["matched"]}
            self.assertEqual(set(by_host.keys()), {"host-a", "host-b"})

            # host-a: mismatch only, no diff numbers
            ha = by_host["host-a"]
            self.assertTrue(ha["schema_mismatch"])
            self.assertIn("計算方式已更新，請以新版重新掃描作為基準", ha["schema_mismatch_message"])
            self.assertNotIn("resolved_count", ha)
            self.assertNotIn("added_count", ha)

            # host-b: full normal diff
            hb = by_host["host-b"]
            self.assertFalse(hb.get("schema_mismatch"))
            self.assertEqual(hb["resolved_count"], 1)
            self.assertEqual(hb["added_count"], 1)
            self.assertEqual(hb["persisted_count"], 1)
            self.assertEqual(hb["pkg_upgraded_total"], 1)

            rep_data = _extract_embedded_data(cur_html)
            self.assertFalse(rep_data["diff_schema_mismatch"])
            self.assertEqual(len(rep_data["host_diffs"]), 2)

            # Verify frontend rendering via Node
            node_bin = shutil.which("node")
            self.assertIsNotNone(node_bin)
            script_src = _extract_script_block(cur_html)
            start_idx = script_src.find("const DEFAULT_DIFF_EMPTY")
            end_idx = script_src.find("if (window.location.protocol !== 'file:')")
            diff_funcs = script_src[start_idx:end_idx]
            harness = f"""
const _mkEl = () => ({{ textContent: '', innerHTML: '', value: '', style: {{}} }});
const diffBox = _mkEl();
const diffSelect = _mkEl();
const diffEng = _mkEl();
const diffFile = _mkEl();
const diffCurWrap = _mkEl();
const diffCurFile = _mkEl();
const diffReset = _mkEl();
const diffStatus = _mkEl();
const DATA = {json.dumps(rep_data, ensure_ascii=False)};
const esc = s => String(s ?? '').replace(/[&<>\"']/g, c => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]));
{diff_funcs}
const defaultHtml = diffBox.innerHTML;
diffEng.value = 'trivy';
showDefaultDiff();
console.log(JSON.stringify({{ defaultHtml, trivyHtml: diffBox.innerHTML, status: diffStatus.textContent }}));
"""
            js_run = os.path.join(tmp, "run_mixed_diff.js")
            with open(js_run, "w", encoding="utf-8") as f:
                f.write(harness)
            proc = subprocess.run([node_bin, js_run], capture_output=True, text=True, check=True)
            out = json.loads(proc.stdout)
            rendered = out["defaultHtml"]
            # Split per-host <details> blocks
            parts = rendered.split("</details>")
            host_a_block = next(p for p in parts if "host-a" in p)
            host_b_block = next(p for p in parts if "host-b" in p)
            self.assertIn("計算方式已更新，請以新版重新掃描作為基準", host_a_block)
            self.assertNotIn("已解決", host_a_block)
            self.assertNotIn("新增", host_a_block)
            self.assertIn("CVE-2026-0002", host_b_block)
            self.assertIn("CVE-2026-0003", host_b_block)
            self.assertIn("openssl", host_b_block)
            # Engine filter should not emit false engine-fallback warning because of host-a
            self.assertNotIn("未包含各工具別標記", out["trivyHtml"])
            self.assertIn("計算方式已更新，請以新版重新掃描作為基準", out["trivyHtml"])

    def test_kernel_flavor_mismatch_classified_as_other_kernel(self):
        with tempfile.TemporaryDirectory() as tmp:
            rep_dir = os.path.join(tmp, "20261224-080000")
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)
            _write_minimal_host(
                rep_dir, "u24-kvm-pkg",
                runtime={"os_pretty": "Ubuntu 24.04.1 LTS", "kernel_running": "6.8.0-60-generic", "reboot_required": False},
                trivy_vulns=[
                    {
                        "VulnerabilityID": "CVE-2026-51001",
                        "PkgName": "linux-image-6.8.0-60-kvm",
                        "InstalledVersion": "6.8.0-60.63",
                        "FixedVersion": "6.8.0-61.64",
                        "Severity": "HIGH",
                    },
                ],
            )
            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-24")
            with open(os.path.join(rep_dir, "summary.json"), encoding="utf-8") as f:
                summary = json.load(f)
            with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                data = _extract_embedded_data(f.read())

            self.assertEqual(summary["kpis"]["active_findings"], 0)
            self.assertEqual(summary["kpis"]["other_kernel"], 1)
            card = data["target_cards"][0]
            self.assertFalse(card["reboot_required"])
            self.assertIn("linux-image-6.8.0-60-kvm", card["other_kernels"])

    def test_container_image_excludes_versioned_kernel_keeps_non_versioned_and_no_warn(self):
        with tempfile.TemporaryDirectory() as tmp:
            rep_dir = os.path.join(tmp, "20261224-090000")
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)
            _write_minimal_host(
                rep_dir, "img-kind-image",
                kind="image",
                runtime={"os_pretty": "Ubuntu 24.04.1 LTS", "kernel_running": "N/A", "reboot_required": False},
                trivy_vulns=[
                    {
                        "VulnerabilityID": "CVE-2026-61001",
                        "PkgName": "linux-image-6.8.0-40-generic",
                        "InstalledVersion": "6.8.0-40.40",
                        "FixedVersion": "6.8.0-50.50",
                        "Severity": "HIGH",
                    },
                    {
                        "VulnerabilityID": "CVE-2026-61002",
                        "PkgName": "linux-modules-6.8.0-40-generic",
                        "InstalledVersion": "6.8.0-40.40",
                        "FixedVersion": "6.8.0-50.50",
                        "Severity": "MEDIUM",
                    },
                    {
                        "VulnerabilityID": "CVE-2026-61003",
                        "PkgName": "linux-hwe-6.8-headers-6.8.0-40",
                        "InstalledVersion": "6.8.0-40.40",
                        "FixedVersion": "6.8.0-50.50",
                        "Severity": "LOW",
                    },
                    {
                        "VulnerabilityID": "CVE-2026-61004",
                        "PkgName": "linux-libc-dev",
                        "InstalledVersion": "6.8.0-40.40",
                        "FixedVersion": "6.8.0-50.50",
                        "Severity": "HIGH",
                    },
                    {
                        "VulnerabilityID": "CVE-2026-61005",
                        "PkgName": "linux-tools-common",
                        "InstalledVersion": "6.8.0-40.40",
                        "FixedVersion": "",
                        "Severity": "LOW",
                    },
                ],
            )
            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-24")
            with open(os.path.join(rep_dir, "summary.json"), encoding="utf-8") as f:
                summary = json.load(f)
            with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                html_text = f.read()
            data = _extract_embedded_data(html_text)

            # Only linux-libc-dev and linux-tools-common are active; versioned kernel pkgs are excluded
            self.assertEqual(summary["kpis"]["active_findings"], 2)
            self.assertEqual(summary["kpis"]["other_kernel"], 3)
            self.assertEqual(
                summary["active_keys"],
                [
                    "img-kind-image|CVE-2026-61004|deb|linux-libc-dev",
                    "img-kind-image|CVE-2026-61005|deb|linux-tools-common",
                ],
            )
            card = data["target_cards"][0]
            self.assertTrue(card["is_container"])
            self.assertFalse(card["kernel_unknown"])
            self.assertFalse(card["reboot_required"])
            self.assertEqual(card["other_kernel_count"], 3)
            self.assertIn("linux-image-6.8.0-40-generic", card["other_kernels"])
            self.assertIn("linux-modules-6.8.0-40-generic", card["other_kernels"])
            self.assertIn("linux-hwe-6.8-headers-6.8.0-40", card["other_kernels"])
            self.assertNotIn("linux-libc-dev", card["other_kernels"])
            self.assertIn("容器使用主機核心", html_text)

            with open(os.path.join(rep_dir, "findings.csv"), encoding="utf-8-sig", newline="") as f:
                csv_rows = {r["Package"]: r["KernelState"] for r in csv.DictReader(f)}
            self.assertEqual(csv_rows["linux-image-6.8.0-40-generic"], "container_kernel")
            self.assertEqual(csv_rows["linux-modules-6.8.0-40-generic"], "container_kernel")
            self.assertEqual(csv_rows["linux-hwe-6.8-headers-6.8.0-40"], "container_kernel")
            self.assertEqual(csv_rows["linux-libc-dev"], "normal")
            self.assertEqual(csv_rows["linux-tools-common"], "normal")

    def test_source_aggregation_preserves_max_epss_and_risk(self):
        with tempfile.TemporaryDirectory() as tmp:
            rep_dir = os.path.join(tmp, "20261224-100000")
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            rootfs = os.path.join(tmp, "collected", "u24")
            os.makedirs(os.path.join(rootfs, "var", "lib", "dpkg"), exist_ok=True)
            with open(os.path.join(rootfs, "var", "lib", "dpkg", "status"), "w", encoding="utf-8") as f:
                f.write(
                    "Package: curl\nStatus: install ok installed\nVersion: 8.5.0-1\n\n"
                    "Package: libcurl4\nStatus: install ok installed\nVersion: 8.5.0-1\nSource: curl (8.5.0-1)\n"
                )

            _write_minimal_host(
                rep_dir, "u24", src=rootfs,
                runtime={"os_pretty": "Ubuntu 24.04.1 LTS", "kernel_running": "6.8.0-60-generic"},
                grype_matches=[
                    {
                        "vulnerability": {
                            "id": "CVE-2026-71001",
                            "severity": "Medium",
                            "epss": [{"cve": "CVE-2026-71001", "epss": 0.12}],
                            "risk": 12.5,
                            "fix": {"state": "fixed", "versions": ["8.5.0-2"]},
                        },
                        "artifact": {
                            "name": "libcurl4",
                            "version": "8.5.0-1",
                            "type": "deb",
                            "purl": "pkg:deb/ubuntu/libcurl4@8.5.0-1?upstream=curl%408.5.0-1",
                        },
                    },
                    {
                        "vulnerability": {
                            "id": "CVE-2026-71001",
                            "severity": "High",
                            "epss": [{"cve": "CVE-2026-71001", "epss": 0.85}],
                            "risk": 78.4,
                            "fix": {"state": "fixed", "versions": ["8.5.0-2"]},
                        },
                        "artifact": {
                            "name": "curl",
                            "version": "8.5.0-1",
                            "type": "deb",
                            "purl": "pkg:deb/ubuntu/curl@8.5.0-1",
                        },
                    },
                ],
            )
            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-24")
            with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                data = _extract_embedded_data(f.read())
            self.assertEqual(len(data["rows"]), 1)
            row = data["rows"][0]
            self.assertEqual(row["source_package"], "curl")
            self.assertAlmostEqual(row["epss"], 0.85, places=4)
            self.assertAlmostEqual(row["risk"], 78.4, places=2)


if __name__ == "__main__":
    unittest.main()
