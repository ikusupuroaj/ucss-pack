#!/usr/bin/env python3
"""Unit tests for Commit 2: OSV rejected/withdrawn CVEs and kernel meta-package resolution."""
import csv
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
PACK_DIR = os.path.dirname(TESTS_DIR)

if PACK_DIR not in sys.path:
    sys.path.insert(0, PACK_DIR)
if TESTS_DIR not in sys.path:
    sys.path.insert(0, TESTS_DIR)

import report_gen  # noqa: E402
import ubuntu_status  # noqa: E402
from test_batch2 import _extract_script_block  # noqa: E402
from test_batch3 import _build_osv_tar, _extract_embedded_data, _run_report_js_probe, _write_host  # noqa: E402


def _write_cdx_sbom(path: str, components: list):
    with open(path, "w", encoding="utf-8") as f:
        json.dump({
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "metadata": {
                "component": {
                    "type": "operating-system",
                    "name": "ubuntu",
                    "version": "20.04",
                }
            },
            "components": components,
        }, f)


def _write_osv_report(path: str, packages: list):
    with open(path, "w", encoding="utf-8") as f:
        json.dump({
            "results": [{
                "source": {"path": "/tmp/sbom.cdx.json", "type": "sbom"},
                "packages": packages,
            }]
        }, f)


class TestRejectedOsvCves(unittest.TestCase):
    """Verify OSV withdrawn/rejected CVEs are excluded from active findings, counted, and filterable."""

    def test_is_osv_vuln_rejected_helper(self):
        self.assertTrue(report_gen.is_osv_vuln_rejected({"withdrawn": "2025-05-01T00:00:00Z"}))
        self.assertTrue(report_gen.is_osv_vuln_rejected({"details": "Rejected reason: Not a security issue."}))
        self.assertTrue(report_gen.is_osv_vuln_rejected({"summary": "rejected reason: duplicate CVE"}))
        self.assertTrue(report_gen.is_osv_vuln_rejected({"details": "** REJECT ** DO NOT USE THIS CANDIDATE NUMBER."}))
        self.assertFalse(report_gen.is_osv_vuln_rejected({"id": "CVE-2026-0001", "withdrawn": "", "details": "Valid bug"}))
        self.assertFalse(report_gen.is_osv_vuln_rejected({}))

    def test_rejected_osv_excluded_from_active_but_kept_in_kpi_csv_and_html_filter(self):
        with tempfile.TemporaryDirectory() as tmp:
            rep_dir = os.path.join(tmp, "20261224-120001")
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            _write_host(
                rep_dir,
                "app1",
                runtime={"os_pretty": "Ubuntu 24.04.1 LTS", "kernel_running": "6.8.0-45-generic"},
                osv_results=[{
                    "source": {"path": "requirements.txt", "type": "lockfile"},
                    "packages": [{
                        "package": {"name": "urllib3", "version": "1.26.5", "ecosystem": "PyPI"},
                        "vulnerabilities": [
                            {
                                "id": "GHSA-rej-1",
                                "aliases": ["CVE-2026-9101"],
                                "summary": "Withdrawn advisory",
                                "details": "Rejected reason: False positive.",
                                "withdrawn": "",
                            },
                            {
                                "id": "GHSA-rej-2",
                                "aliases": ["CVE-2026-9102"],
                                "summary": "Withdrawn by timestamp",
                                "details": "Some details",
                                "withdrawn": "2026-01-10T00:00:00Z",
                            },
                            {
                                "id": "GHSA-valid-1",
                                "aliases": ["CVE-2026-9103"],
                                "summary": "Valid high issue",
                                "details": "Real issue",
                                "affected": [{
                                    "package": {"name": "urllib3", "ecosystem": "PyPI"},
                                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.26.18"}]}],
                                }],
                            },
                        ],
                        "groups": [
                            {"ids": ["GHSA-rej-1"], "aliases": ["CVE-2026-9101"], "max_severity": "9.8"},
                            {"ids": ["GHSA-rej-2"], "aliases": ["CVE-2026-9102"], "max_severity": "7.5"},
                            {"ids": ["GHSA-valid-1"], "aliases": ["CVE-2026-9103"], "max_severity": "8.0"},
                        ],
                    }],
                }],
            )

            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-24")

            with open(os.path.join(rep_dir, "summary.json"), encoding="utf-8") as f:
                summary = json.load(f)
            with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                html_text = f.read()
            data = _extract_embedded_data(html_text)

            # Only CVE-2026-9103 is active; 2 rejected OSV CVEs excluded from active_findings & recommendations & host lamp
            self.assertEqual(summary["kpis"]["active_findings"], 1)
            self.assertEqual(summary["kpis"]["rejected_cves"], 2)
            self.assertEqual(summary["active_keys"], ["app1|CVE-2026-9103|pypi|urllib3"])
            self.assertEqual(len(data["top_actions"]), 1)
            self.assertEqual(data["target_cards"][0]["active_total"], 1)

            # CSV still contains all 3 rows with FixStatus == 'rejected' for the 2 withdrawn CVEs
            with open(os.path.join(rep_dir, "findings.csv"), encoding="utf-8-sig", newline="") as f:
                csv_rows = {r["CVE/ID"]: r for r in csv.DictReader(f)}
            self.assertEqual(csv_rows["CVE-2026-9101"]["FixStatus"], "rejected")
            self.assertEqual(csv_rows["CVE-2026-9102"]["FixStatus"], "rejected")
            self.assertEqual(csv_rows["CVE-2026-9103"]["FixStatus"], "available")

            # HTML dropdown and JS filter show rejected CVEs on demand while excluding them from 'active'
            self.assertIn('<option value="rejected">已撤銷 CVE（不計入待處理）</option>', html_text)
            probe = """
_els['fFixStatus'].value = 'active';
renderTable();
const activeIds = filtered.map(r => r.id);
_els['fFixStatus'].value = 'rejected';
renderTable();
const rejectedIds = filtered.map(r => r.id);
console.log(JSON.stringify({
  activeIds,
  rejectedIds,
  kpiHtml: _els['kpiBox'].innerHTML,
  rejNote: _els['rejectedSummaryNote'].innerHTML,
  tbody: _els['tbody'].innerHTML,
}));
"""
            res = _run_report_js_probe(tmp, html_text, probe)
            self.assertEqual(res["activeIds"], ["CVE-2026-9103"])
            self.assertEqual(sorted(res["rejectedIds"]), ["CVE-2026-9101", "CVE-2026-9102"])
            self.assertIn("已撤銷 CVE", res["kpiHtml"])
            self.assertIn("2", res["rejNote"])
            self.assertIn("已撤銷 CVE", res["tbody"])

            node_bin = shutil.which("node")
            self.assertIsNotNone(node_bin)
            js_path = os.path.join(tmp, "rep_rej.js")
            with open(js_path, "w", encoding="utf-8") as f:
                f.write(_extract_script_block(html_text))
            chk = subprocess.run([node_bin, "--check", js_path], capture_output=True, text=True)
            self.assertEqual(chk.returncode, 0, msg=chk.stderr)

    def test_grype_valid_plus_osv_rejected_not_hidden(self):
        with tempfile.TemporaryDirectory() as tmp:
            rep_dir = os.path.join(tmp, "20261224-120002")
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            _write_host(
                rep_dir,
                "app2",
                runtime={"os_pretty": "Ubuntu 24.04.1 LTS", "kernel_running": "6.8.0-45-generic"},
                grype_matches=[{
                    "vulnerability": {
                        "id": "CVE-2026-9201",
                        "severity": "High",
                        "fix": {"state": "fixed", "versions": ["2.0.1"]},
                    },
                    "artifact": {
                        "name": "requests",
                        "version": "2.0.0",
                        "type": "python",
                        "purl": "pkg:pypi/requests@2.0.0",
                    },
                }],
                osv_results=[{
                    "source": {"path": "requirements.txt", "type": "lockfile"},
                    "packages": [{
                        "package": {"name": "requests", "version": "2.0.0", "ecosystem": "PyPI"},
                        "vulnerabilities": [{
                            "id": "PYSEC-2026-9201",
                            "aliases": ["CVE-2026-9201"],
                            "details": "Rejected reason: disputed by maintainer",
                            "withdrawn": "2026-02-01T00:00:00Z",
                        }],
                        "groups": [{
                            "ids": ["PYSEC-2026-9201"],
                            "aliases": ["CVE-2026-9201"],
                            "max_severity": "7.5",
                        }],
                    }],
                }],
            )

            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-24")
            with open(os.path.join(rep_dir, "summary.json"), encoding="utf-8") as f:
                summary = json.load(f)
            with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                data = _extract_embedded_data(f.read())

            self.assertEqual(summary["kpis"]["active_findings"], 1)
            self.assertEqual(summary["kpis"]["rejected_cves"], 0)
            self.assertEqual(summary["active_keys"], ["app2|CVE-2026-9201|pypi|requests"])
            row = data["rows"][0]
            self.assertFalse(row["is_rejected"])
            self.assertEqual(row["fix_status"], "available")
            self.assertEqual(row["fixed_version"], "2.0.1")

    def test_rejected_cves_quota_preserved_over_3000_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            rep_dir = os.path.join(tmp, "20261224-120003")
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            trivy_vulns = []
            for i in range(3100):
                trivy_vulns.append({
                    "VulnerabilityID": f"CVE-2026-{i + 1:05d}",
                    "PkgName": f"pkg-{i:04d}",
                    "InstalledVersion": "1.0.0",
                    "FixedVersion": "1.0.1" if i < 2000 else "",
                    "Severity": "HIGH" if i < 2000 else "LOW",
                })

            osv_pkgs = []
            for j in range(150):
                cid = f"CVE-2026-R{j:04d}"
                gid = f"GHSA-rej-{j:04d}"
                osv_pkgs.append({
                    "package": {"name": f"osvpkg-{j:04d}", "version": "1.0.0", "ecosystem": "PyPI"},
                    "vulnerabilities": [{
                        "id": gid,
                        "aliases": [cid],
                        "withdrawn": "2026-03-01T00:00:00Z",
                        "details": "Rejected reason: withdrawn upstream",
                    }],
                    "groups": [{
                        "ids": [gid],
                        "aliases": [cid],
                        "max_severity": "5.0",
                    }],
                })

            _write_host(
                rep_dir,
                "big-host",
                runtime={"os_pretty": "Rocky Linux 9.4"},
                trivy_metadata={"OS": {"Family": "rocky", "Name": "9.4"}},
                trivy_vulns=trivy_vulns,
                osv_results=[{"source": {"path": "requirements.txt", "type": "lockfile"}, "packages": osv_pkgs}],
            )

            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-24")
            with open(os.path.join(rep_dir, "summary.json"), encoding="utf-8") as f:
                summary = json.load(f)
            with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                html_text = f.read()
            data = _extract_embedded_data(html_text)

            self.assertEqual(summary["kpis"]["active_findings"], 3100)
            self.assertEqual(summary["kpis"]["rejected_cves"], 150)
            self.assertEqual(data["embed_stats"]["rejected"]["total"], 150)
            self.assertGreaterEqual(data["embed_stats"]["rejected"]["embedded"], 100)
            self.assertGreaterEqual(data["embed_stats"]["by_status"]["rejected"]["embedded"], 100)

            probe = """
_els['fFixStatus'].value = 'rejected';
renderTable();
console.log(JSON.stringify({ count: filtered.length, rowCount: _els['rowCount'].textContent }));
"""
            res = _run_report_js_probe(tmp, html_text, probe)
            self.assertGreaterEqual(res["count"], 100)

    def test_osv_group_partial_rejected_remains_active(self):
        """Mutation guard (b): group with 1 rejected + 1 valid vuln must NOT be marked rejected (all vs any)."""
        with tempfile.TemporaryDirectory() as tmp:
            rep_dir = os.path.join(tmp, "20261224-120004")
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            _write_host(
                rep_dir,
                "app-partial",
                runtime={"os_pretty": "Ubuntu 24.04.1 LTS", "kernel_running": "6.8.0-45-generic"},
                osv_results=[{
                    "source": {"path": "requirements.txt", "type": "lockfile"},
                    "packages": [{
                        "package": {"name": "urllib3", "version": "1.26.5", "ecosystem": "PyPI"},
                        "vulnerabilities": [
                            {
                                "id": "GHSA-part-rej",
                                "aliases": ["CVE-2026-9301"],
                                "summary": "Withdrawn duplicate advisory",
                                "details": "Rejected reason: duplicate of another entry.",
                            },
                            {
                                "id": "GHSA-part-valid",
                                "aliases": ["CVE-2026-9301"],
                                "summary": "Active vulnerability in same group",
                                "details": "Real security impact.",
                                "affected": [{
                                    "package": {"name": "urllib3", "ecosystem": "PyPI"},
                                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.26.19"}]}],
                                }],
                            },
                        ],
                        "groups": [{
                            "ids": ["GHSA-part-rej", "GHSA-part-valid"],
                            "aliases": ["CVE-2026-9301"],
                            "max_severity": "8.1",
                        }],
                    }],
                }],
            )

            from collections import Counter
            findings = {}
            ec = Counter()
            rt = {}
            report_gen.parse_osv(os.path.join(rep_dir, "raw", "app-partial-osv.json"), "app-partial", findings, ec, rt)
            self.assertEqual(len(findings), 1)
            self.assertFalse(next(iter(findings.values()))["osv_rejected"])

            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-24")
            with open(os.path.join(rep_dir, "summary.json"), encoding="utf-8") as f:
                summary = json.load(f)
            with open(os.path.join(rep_dir, "findings.csv"), encoding="utf-8-sig", newline="") as f:
                csv_rows = {r["CVE/ID"]: r for r in csv.DictReader(f)}

            self.assertEqual(summary["kpis"]["active_findings"], 1)
            self.assertEqual(summary["kpis"]["rejected_cves"], 0)
            self.assertNotEqual(csv_rows["CVE-2026-9301"]["FixStatus"], "rejected")
            self.assertEqual(csv_rows["CVE-2026-9301"]["FixStatus"], "available")

    def test_osv_withdrawn_timestamp_only_without_text_is_rejected(self):
        """Mutation guard (c): withdrawn timestamp alone (no 'Rejected reason'/'REJECT' text) marks CVE rejected."""
        with tempfile.TemporaryDirectory() as tmp:
            rep_dir = os.path.join(tmp, "20261224-120005")
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            _write_host(
                rep_dir,
                "app-withdrawn",
                runtime={"os_pretty": "Ubuntu 24.04.1 LTS", "kernel_running": "6.8.0-45-generic"},
                osv_results=[{
                    "source": {"path": "requirements.txt", "type": "lockfile"},
                    "packages": [{
                        "package": {"name": "requests", "version": "2.28.0", "ecosystem": "PyPI"},
                        "vulnerabilities": [{
                            "id": "GHSA-wd-only",
                            "aliases": ["CVE-2026-9302"],
                            "withdrawn": "2025-06-01T00:00:00Z",
                            "summary": "Routine advisory entry",
                            "details": "Standard advisory description without any withdrawal keywords.",
                        }],
                        "groups": [{
                            "ids": ["GHSA-wd-only"],
                            "aliases": ["CVE-2026-9302"],
                            "max_severity": "7.5",
                        }],
                    }],
                }],
            )

            from collections import Counter
            findings = {}
            ec = Counter()
            rt = {}
            report_gen.parse_osv(os.path.join(rep_dir, "raw", "app-withdrawn-osv.json"), "app-withdrawn", findings, ec, rt)
            self.assertEqual(len(findings), 1)
            self.assertTrue(next(iter(findings.values()))["osv_rejected"])

            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-24")
            with open(os.path.join(rep_dir, "summary.json"), encoding="utf-8") as f:
                summary = json.load(f)
            with open(os.path.join(rep_dir, "findings.csv"), encoding="utf-8-sig", newline="") as f:
                csv_rows = {r["CVE/ID"]: r for r in csv.DictReader(f)}

            self.assertEqual(summary["kpis"]["active_findings"], 0)
            self.assertEqual(summary["kpis"]["rejected_cves"], 1)
            self.assertEqual(csv_rows["CVE-2026-9302"]["FixStatus"], "rejected")


class TestKernelMetaPackageResolution(unittest.TestCase):
    """Verify kernel meta-package maps to installed running kernel version via SBOM/dpkg and Canonical DB."""

    def test_linux_kvm_meta_package_via_sbom_installed_kernel(self):
        with tempfile.TemporaryDirectory() as tmp:
            tar_path = os.path.join(tmp, "osv.tar.xz")
            db_path = os.path.join(tmp, "status.sqlite")
            _build_osv_tar(
                tar_path,
                {
                    # (a) fixed == "" -> none
                    "osv/cve/2026/UBUNTU-CVE-2026-4001.json": {
                        "id": "UBUNTU-CVE-2026-4001",
                        "upstream": ["CVE-2026-4001"],
                        "modified": "2026-12-23T00:00:00Z",
                        "severity": [{"type": "Ubuntu", "score": "medium"}],
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:Pro:20.04:LTS", "name": "linux-kvm"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
                        }],
                    },
                    # (b) fixed == "5.4.0-1130.139" <= installed 5.4.0-1133.142 -> not_affected
                    "osv/cve/2026/UBUNTU-CVE-2026-4002.json": {
                        "id": "UBUNTU-CVE-2026-4002",
                        "upstream": ["CVE-2026-4002"],
                        "modified": "2026-12-23T00:00:00Z",
                        "severity": [{"type": "Ubuntu", "score": "high"}],
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:Pro:20.04:LTS", "name": "linux-kvm"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.4.0-1130.139"}]}],
                            "ecosystem_specific": {"availability": "Available with Ubuntu Pro (Infra-only)"},
                        }],
                    },
                    # (c) fixed == "5.4.0-1140.149" > installed 5.4.0-1133.142 -> pro
                    "osv/cve/2026/UBUNTU-CVE-2026-4003.json": {
                        "id": "UBUNTU-CVE-2026-4003",
                        "upstream": ["CVE-2026-4003"],
                        "modified": "2026-12-23T00:00:00Z",
                        "severity": [{"type": "Ubuntu", "score": "high"}],
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:Pro:20.04:LTS", "name": "linux-kvm"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.4.0-1140.149"}]}],
                            "ecosystem_specific": {"availability": "Available with Ubuntu Pro (Infra-only)"},
                        }],
                    },
                },
                compression="xz",
            )
            ubuntu_status.update(db_path=db_path, from_tar=tar_path)

            rep_dir = os.path.join(tmp, "20261224-120010")
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            # Note: deliberately NO dpkg/status directory; SBOM alone supplies installed kernel packages!
            _write_host(
                rep_dir,
                "u20",
                runtime={"os_pretty": "Ubuntu 20.04.6 LTS", "kernel_running": "5.4.0-1133-kvm"},
            )
            raw_dir = os.path.join(rep_dir, "raw")
            _write_cdx_sbom(
                os.path.join(raw_dir, "u20.cdx.json"),
                [
                    {
                        "type": "library",
                        "name": "linux-kvm",
                        "version": "5.4.0.1133.129",
                        "purl": "pkg:deb/ubuntu/linux-kvm@5.4.0.1133.129?arch=amd64&upstream=linux-meta-kvm&distro=ubuntu-20.04",
                    },
                    {
                        "type": "library",
                        "name": "linux-image-5.4.0-1133-kvm",
                        "version": "5.4.0-1133.142",
                        "purl": "pkg:deb/ubuntu/linux-image-5.4.0-1133-kvm@5.4.0-1133.142?arch=amd64&upstream=linux-kvm%405.4.0-1133.142&distro=ubuntu-20.04",
                    },
                ],
            )
            _write_osv_report(
                os.path.join(raw_dir, "u20-osv.json"),
                [{
                    "package": {
                        "name": "linux-kvm",
                        "version": "5.4.0.1133.129",
                        "ecosystem": "Ubuntu:20.04",
                        "purl": "pkg:deb/ubuntu/linux-kvm@5.4.0.1133.129?arch=amd64&upstream=linux-meta-kvm&distro=ubuntu-20.04",
                    },
                    "vulnerabilities": [
                        {"id": "UBUNTU-CVE-2026-4001", "aliases": ["CVE-2026-4001"], "summary": "No fix"},
                        {"id": "UBUNTU-CVE-2026-4002", "aliases": ["CVE-2026-4002"], "summary": "Already fixed"},
                        {"id": "UBUNTU-CVE-2026-4003", "aliases": ["CVE-2026-4003"], "summary": "Pro fix available"},
                    ],
                    "groups": [
                        {"ids": ["UBUNTU-CVE-2026-4001"], "aliases": ["CVE-2026-4001"], "max_severity": "5.5"},
                        {"ids": ["UBUNTU-CVE-2026-4002"], "aliases": ["CVE-2026-4002"], "max_severity": "7.8"},
                        {"ids": ["UBUNTU-CVE-2026-4003"], "aliases": ["CVE-2026-4003"], "max_severity": "7.8"},
                    ],
                }],
            )

            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-24", ubuntu_db=db_path)
            with open(os.path.join(rep_dir, "summary.json"), encoding="utf-8") as f:
                summary = json.load(f)
            with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                data = _extract_embedded_data(f.read())

            by_cve = {r["id"]: r for r in data["rows"]}
            self.assertEqual(by_cve["CVE-2026-4001"]["fix_status"], "none")
            self.assertEqual(by_cve["CVE-2026-4001"]["fix_source"], "canonical_osv")

            self.assertEqual(by_cve["CVE-2026-4002"]["fix_status"], "not_affected")
            self.assertEqual(by_cve["CVE-2026-4002"]["fix_source"], "canonical_osv")

            self.assertEqual(by_cve["CVE-2026-4003"]["fix_status"], "pro")
            self.assertEqual(by_cve["CVE-2026-4003"]["fix_source"], "canonical_osv")
            self.assertTrue(by_cve["CVE-2026-4003"]["fixed"])
            self.assertEqual(by_cve["CVE-2026-4003"]["fixed_version"], "5.4.0-1140.149")

            self.assertEqual(summary["kpis"]["active_findings"], 2)
            self.assertEqual(summary["kpis"]["fix_none"], 1)
            self.assertEqual(summary["kpis"]["fix_pro"], 1)
            self.assertEqual(summary["kpis"]["not_affected"], 1)

    def test_meta_kernel_without_matching_installed_kernel_falls_back_to_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            tar_path = os.path.join(tmp, "osv.tar.xz")
            db_path = os.path.join(tmp, "status.sqlite")
            _build_osv_tar(
                tar_path,
                {
                    "osv/cve/2026/UBUNTU-CVE-2026-4004.json": {
                        "id": "UBUNTU-CVE-2026-4004",
                        "upstream": ["CVE-2026-4004"],
                        "modified": "2026-12-23T00:00:00Z",
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:Pro:20.04:LTS", "name": "linux-kvm"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.4.0-1130.139"}]}],
                        }],
                    },
                },
                compression="xz",
            )
            ubuntu_status.update(db_path=db_path, from_tar=tar_path)

            rep_dir = os.path.join(tmp, "20261224-120011")
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            _write_host(
                rep_dir,
                "u20-nomap",
                runtime={"os_pretty": "Ubuntu 20.04.6 LTS", "kernel_running": "5.4.0-1133-kvm"},
            )
            raw_dir = os.path.join(rep_dir, "raw")
            # SBOM has ONLY the meta-package and NO installed linux-image-5.4.0-1133-kvm
            _write_cdx_sbom(
                os.path.join(raw_dir, "u20-nomap.cdx.json"),
                [{
                    "type": "library",
                    "name": "linux-kvm",
                    "version": "5.4.0.1133.129",
                    "purl": "pkg:deb/ubuntu/linux-kvm@5.4.0.1133.129?arch=amd64&upstream=linux-meta-kvm&distro=ubuntu-20.04",
                }],
            )
            _write_osv_report(
                os.path.join(raw_dir, "u20-nomap-osv.json"),
                [{
                    "package": {
                        "name": "linux-kvm",
                        "version": "5.4.0.1133.129",
                        "ecosystem": "Ubuntu:20.04",
                        "purl": "pkg:deb/ubuntu/linux-kvm@5.4.0.1133.129?arch=amd64&upstream=linux-meta-kvm&distro=ubuntu-20.04",
                    },
                    "vulnerabilities": [
                        {"id": "UBUNTU-CVE-2026-4004", "aliases": ["CVE-2026-4004"], "summary": "Test"},
                    ],
                    "groups": [
                        {"ids": ["UBUNTU-CVE-2026-4004"], "aliases": ["CVE-2026-4004"], "max_severity": "7.5"},
                    ],
                }],
            )

            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-24", ubuntu_db=db_path)
            with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                data = _extract_embedded_data(f.read())
            self.assertEqual(data["rows"][0]["fix_status"], "unknown")

    def test_linux_generic_meta_package_resolves_to_linux_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            tar_path = os.path.join(tmp, "osv.tar.xz")
            db_path = os.path.join(tmp, "status.sqlite")
            _build_osv_tar(
                tar_path,
                {
                    "osv/cve/2026/UBUNTU-CVE-2026-4010.json": {
                        "id": "UBUNTU-CVE-2026-4010",
                        "upstream": ["CVE-2026-4010"],
                        "modified": "2026-12-23T00:00:00Z",
                        "severity": [{"type": "Ubuntu", "score": "high"}],
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "linux"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "6.8.0-50.51"}]}],
                            "ecosystem_specific": {"availability": "No subscription required"},
                        }],
                    },
                },
                compression="xz",
            )
            ubuntu_status.update(db_path=db_path, from_tar=tar_path)

            rep_dir = os.path.join(tmp, "20261224-120012")
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            _write_host(
                rep_dir,
                "u24-gen",
                runtime={"os_pretty": "Ubuntu 24.04.1 LTS", "kernel_running": "6.8.0-45-generic"},
            )
            raw_dir = os.path.join(rep_dir, "raw")
            _write_cdx_sbom(
                os.path.join(raw_dir, "u24-gen.cdx.json"),
                [
                    {
                        "type": "library",
                        "name": "linux-generic",
                        "version": "6.8.0.45.46",
                        "purl": "pkg:deb/ubuntu/linux-generic@6.8.0.45.46?arch=amd64&distro=ubuntu-24.04",
                    },
                    {
                        "type": "library",
                        "name": "linux-image-6.8.0-45-generic",
                        "version": "6.8.0-45.45",
                        "purl": "pkg:deb/ubuntu/linux-image-6.8.0-45-generic@6.8.0-45.45?arch=amd64&upstream=linux%406.8.0-45.45&distro=ubuntu-24.04",
                    },
                ],
            )
            # Update SBOM OS version to 24.04
            with open(os.path.join(raw_dir, "u24-gen.cdx.json"), encoding="utf-8") as f:
                sbom_doc = json.load(f)
            sbom_doc["metadata"]["component"]["version"] = "24.04"
            with open(os.path.join(raw_dir, "u24-gen.cdx.json"), "w", encoding="utf-8") as f:
                json.dump(sbom_doc, f)

            _write_osv_report(
                os.path.join(raw_dir, "u24-gen-osv.json"),
                [{
                    "package": {
                        "name": "linux-generic",
                        "version": "6.8.0.45.46",
                        "ecosystem": "Ubuntu:24.04",
                        "purl": "pkg:deb/ubuntu/linux-generic@6.8.0.45.46?arch=amd64&distro=ubuntu-24.04",
                    },
                    "vulnerabilities": [
                        {"id": "UBUNTU-CVE-2026-4010", "aliases": ["CVE-2026-4010"], "summary": "Generic kernel CVE"},
                    ],
                    "groups": [
                        {"ids": ["UBUNTU-CVE-2026-4010"], "aliases": ["CVE-2026-4010"], "max_severity": "7.5"},
                    ],
                }],
            )

            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-24", ubuntu_db=db_path)
            with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                data = _extract_embedded_data(f.read())
            row = data["rows"][0]
            self.assertEqual(row["source_package"], "linux")
            self.assertEqual(row["fix_status"], "available")
            self.assertEqual(row["fixed_version"], "6.8.0-50.51")

    def test_meta_kernel_maps_strictly_to_running_kernel_among_multiple_installed(self):
        """Mutation guard (d): linux-kvm meta-package maps to running 5.4.0-1133-kvm, NOT older 1100 or newer 1150."""
        with tempfile.TemporaryDirectory() as tmp:
            tar_path = os.path.join(tmp, "osv.tar.xz")
            db_path = os.path.join(tmp, "status.sqlite")
            _build_osv_tar(
                tar_path,
                {
                    # Scenario 1: Canonical Pro fix at 5.4.0-1140.149 -> running 1133 must be 'pro' (1150 would yield 'not_affected')
                    "osv/cve/2026/UBUNTU-CVE-2026-4101.json": {
                        "id": "UBUNTU-CVE-2026-4101",
                        "upstream": ["CVE-2026-4101"],
                        "modified": "2026-12-23T00:00:00Z",
                        "severity": [{"type": "Ubuntu", "score": "high"}],
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:Pro:20.04:LTS", "name": "linux-kvm"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.4.0-1140.149"}]}],
                            "ecosystem_specific": {"availability": "Available with Ubuntu Pro (Infra-only)"},
                        }],
                    },
                    # Scenario 2: Canonical Pro fix at 5.4.0-1120.125 -> running 1133 must be 'not_affected' (1100 would yield 'pro')
                    "osv/cve/2026/UBUNTU-CVE-2026-4102.json": {
                        "id": "UBUNTU-CVE-2026-4102",
                        "upstream": ["CVE-2026-4102"],
                        "modified": "2026-12-23T00:00:00Z",
                        "severity": [{"type": "Ubuntu", "score": "high"}],
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:Pro:20.04:LTS", "name": "linux-kvm"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.4.0-1120.125"}]}],
                            "ecosystem_specific": {"availability": "Available with Ubuntu Pro (Infra-only)"},
                        }],
                    },
                },
                compression="xz",
            )
            ubuntu_status.update(db_path=db_path, from_tar=tar_path)

            rep_dir = os.path.join(tmp, "20261224-120013")
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            _write_host(
                rep_dir,
                "u20-multi",
                runtime={"os_pretty": "Ubuntu 20.04.6 LTS", "kernel_running": "5.4.0-1133-kvm"},
            )
            raw_dir = os.path.join(rep_dir, "raw")
            _write_cdx_sbom(
                os.path.join(raw_dir, "u20-multi.cdx.json"),
                [
                    {
                        "type": "library",
                        "name": "linux-kvm",
                        "version": "5.4.0.1133.129",
                        "purl": "pkg:deb/ubuntu/linux-kvm@5.4.0.1133.129?arch=amd64&upstream=linux-meta-kvm&distro=ubuntu-20.04",
                    },
                    {
                        "type": "library",
                        "name": "linux-image-5.4.0-1100-kvm",
                        "version": "5.4.0-1100.109",
                        "purl": "pkg:deb/ubuntu/linux-image-5.4.0-1100-kvm@5.4.0-1100.109?arch=amd64&upstream=linux-kvm%405.4.0-1100.109&distro=ubuntu-20.04",
                    },
                    {
                        "type": "library",
                        "name": "linux-image-5.4.0-1133-kvm",
                        "version": "5.4.0-1133.142",
                        "purl": "pkg:deb/ubuntu/linux-image-5.4.0-1133-kvm@5.4.0-1133.142?arch=amd64&upstream=linux-kvm%405.4.0-1133.142&distro=ubuntu-20.04",
                    },
                    {
                        "type": "library",
                        "name": "linux-image-5.4.0-1150-kvm",
                        "version": "5.4.0-1150.160",
                        "purl": "pkg:deb/ubuntu/linux-image-5.4.0-1150-kvm@5.4.0-1150.160?arch=amd64&upstream=linux-kvm%405.4.0-1150.160&distro=ubuntu-20.04",
                    },
                ],
            )
            _write_osv_report(
                os.path.join(raw_dir, "u20-multi-osv.json"),
                [{
                    "package": {
                        "name": "linux-kvm",
                        "version": "5.4.0.1133.129",
                        "ecosystem": "Ubuntu:20.04",
                        "purl": "pkg:deb/ubuntu/linux-kvm@5.4.0.1133.129?arch=amd64&upstream=linux-meta-kvm&distro=ubuntu-20.04",
                    },
                    "vulnerabilities": [
                        {"id": "UBUNTU-CVE-2026-4101", "aliases": ["CVE-2026-4101"], "summary": "Needs 1140 Pro"},
                        {"id": "UBUNTU-CVE-2026-4102", "aliases": ["CVE-2026-4102"], "summary": "Fixed in 1120 Pro"},
                    ],
                    "groups": [
                        {"ids": ["UBUNTU-CVE-2026-4101"], "aliases": ["CVE-2026-4101"], "max_severity": "7.8"},
                        {"ids": ["UBUNTU-CVE-2026-4102"], "aliases": ["CVE-2026-4102"], "max_severity": "7.8"},
                    ],
                }],
            )

            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-24", ubuntu_db=db_path)
            with open(os.path.join(rep_dir, "summary.json"), encoding="utf-8") as f:
                summary = json.load(f)
            with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                data = _extract_embedded_data(f.read())

            by_cve = {r["id"]: r for r in data["rows"]}
            # Scenario 1: 1133 < 1140 -> pro
            self.assertEqual(by_cve["CVE-2026-4101"]["fix_status"], "pro")
            self.assertTrue(by_cve["CVE-2026-4101"]["fixed"])
            self.assertEqual(by_cve["CVE-2026-4101"]["fixed_version"], "5.4.0-1140.149")

            # Scenario 2: 1133 > 1120 -> not_affected
            self.assertEqual(by_cve["CVE-2026-4102"]["fix_status"], "not_affected")
            self.assertEqual(by_cve["CVE-2026-4102"]["fix_source"], "canonical_osv")

            self.assertEqual(summary["kpis"]["active_findings"], 1)
            self.assertEqual(summary["kpis"]["fix_pro"], 1)
            self.assertEqual(summary["kpis"]["not_affected"], 1)


if __name__ == "__main__":
    unittest.main()
