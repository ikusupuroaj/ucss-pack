#!/usr/bin/env python3
"""Unit tests for Commit 1: unified severity precedence, SeveritySource, and schema_version=3."""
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


class TestUbuntuPriorityLookup(unittest.TestCase):
    """Verify Canonical ubuntu_priority 3-tier lookup and normalization in ubuntu_status.py."""

    def test_normalization_mapping_and_untriaged_never_unknown(self):
        self.assertEqual(ubuntu_status.normalize_ubuntu_priority("critical"), "CRITICAL")
        self.assertEqual(ubuntu_status.normalize_ubuntu_priority("HIGH"), "HIGH")
        self.assertEqual(ubuntu_status.normalize_ubuntu_priority("Medium"), "MEDIUM")
        self.assertEqual(ubuntu_status.normalize_ubuntu_priority("low"), "LOW")
        self.assertEqual(ubuntu_status.normalize_ubuntu_priority("negligible"), "LOW")
        self.assertEqual(ubuntu_status.normalize_ubuntu_priority("untriaged"), "")
        self.assertEqual(ubuntu_status.normalize_ubuntu_priority("UNTRIAGED"), "")
        self.assertEqual(ubuntu_status.normalize_ubuntu_priority(""), "")
        self.assertEqual(ubuntu_status.normalize_ubuntu_priority(None), "")

    def test_three_tier_priority_fallback_and_negligible(self):
        with tempfile.TemporaryDirectory() as tmp:
            tar_path = os.path.join(tmp, "osv.tar.xz")
            db_path = os.path.join(tmp, "status.sqlite")
            _build_osv_tar(
                tar_path,
                {
                    # CVE-2026-1001: 24.04 curl has 'medium' (exact tier 1)
                    "osv/cve/2026/UBUNTU-CVE-2026-1001.json": {
                        "id": "UBUNTU-CVE-2026-1001",
                        "upstream": ["CVE-2026-1001"],
                        "modified": "2026-12-23T00:00:00Z",
                        "severity": [{"type": "Ubuntu", "score": "medium"}],
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "curl"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "8.5.0-2"}]}],
                        }],
                    },
                    # CVE-2026-1002: 24.04 bash is 'untriaged', but same release 24.04 openssl is 'high' (tier 2)
                    "osv/cve/2026/UBUNTU-CVE-2026-1002-a.json": {
                        "id": "UBUNTU-CVE-2026-1002",
                        "upstream": ["CVE-2026-1002"],
                        "modified": "2026-12-23T00:00:00Z",
                        "severity": [{"type": "Ubuntu", "score": "untriaged"}],
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "bash"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
                        }],
                    },
                    "osv/cve/2026/UBUNTU-CVE-2026-1002-b.json": {
                        "id": "UBUNTU-CVE-2026-1002",
                        "upstream": ["CVE-2026-1002"],
                        "modified": "2026-12-23T00:00:00Z",
                        "severity": [{"type": "Ubuntu", "score": "high"}],
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "openssl"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
                        }],
                    },
                    # CVE-2026-1003: only in 22.04 with 'negligible' (tier 3 for 24.04 -> LOW)
                    "osv/cve/2026/UBUNTU-CVE-2026-1003.json": {
                        "id": "UBUNTU-CVE-2026-1003",
                        "upstream": ["CVE-2026-1003"],
                        "modified": "2026-12-23T00:00:00Z",
                        "severity": [{"type": "Ubuntu", "score": "negligible"}],
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:22.04:LTS", "name": "zlib"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
                        }],
                    },
                    # CVE-2026-1004: only 'untriaged' -> must return '' (not UNKNOWN)
                    "osv/cve/2026/UBUNTU-CVE-2026-1004.json": {
                        "id": "UBUNTU-CVE-2026-1004",
                        "upstream": ["CVE-2026-1004"],
                        "modified": "2026-12-23T00:00:00Z",
                        "severity": [{"type": "Ubuntu", "score": "untriaged"}],
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "vim"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
                        }],
                    },
                },
                compression="xz",
            )
            ubuntu_status.update(db_path=db_path, from_tar=tar_path)

            with ubuntu_status.UbuntuStatusDB(db_path=db_path) as db:
                self.assertEqual(db.lookup_ubuntu_priority("24.04", "curl", "CVE-2026-1001"), "MEDIUM")
                self.assertEqual(db.lookup_ubuntu_priority("24.04", "bash", "CVE-2026-1002"), "HIGH")
                self.assertEqual(db.lookup_ubuntu_priority("24.04", "curl", "CVE-2026-1003"), "LOW")
                self.assertEqual(db.lookup_ubuntu_priority("24.04", "vim", "CVE-2026-1004"), "")
                self.assertEqual(db.lookup_ubuntu_priority("24.04", "curl", "CVE-2026-9999"), "")


class TestUnifiedSeverityRules(unittest.TestCase):
    """Verify resolve_unified_severity(), engine_severities preservation, and no cross-engine max()."""

    def test_osv_cvss_does_not_override_canonical_sqlite_or_osv_ubuntu(self):
        with tempfile.TemporaryDirectory() as tmp:
            tar_path = os.path.join(tmp, "osv.tar.xz")
            db_path = os.path.join(tmp, "status.sqlite")
            _build_osv_tar(
                tar_path,
                {
                    "osv/cve/2026/UBUNTU-CVE-2026-2001.json": {
                        "id": "UBUNTU-CVE-2026-2001",
                        "upstream": ["CVE-2026-2001"],
                        "modified": "2026-12-23T00:00:00Z",
                        "severity": [{"type": "Ubuntu", "score": "medium"}],
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "curl"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "8.5.0-2"}]}],
                        }],
                    },
                },
                compression="xz",
            )
            ubuntu_status.update(db_path=db_path, from_tar=tar_path)

            # Parse OSV JSON where max_severity=9.8 (CRITICAL) AND vulnerability.severity has Ubuntu=medium
            osv_path = os.path.join(tmp, "u24-osv.json")
            with open(osv_path, "w", encoding="utf-8") as f:
                json.dump({
                    "results": [{
                        "source": {"path": "var/lib/dpkg/status", "type": "os"},
                        "packages": [{
                            "package": {
                                "name": "curl",
                                "version": "8.5.0-1",
                                "ecosystem": "Ubuntu:24.04",
                                "purl": "pkg:deb/ubuntu/curl@8.5.0-1",
                            },
                            "vulnerabilities": [{
                                "id": "UBUNTU-CVE-2026-2001",
                                "summary": "curl issue",
                                "severity": [
                                    {"type": "Ubuntu", "score": "medium"},
                                    {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
                                ],
                                "affected": [{
                                    "package": {"ecosystem": "Ubuntu:24.04", "name": "curl"},
                                    "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "8.5.0-2"}]}],
                                }],
                            }],
                            "groups": [{
                                "ids": ["UBUNTU-CVE-2026-2001"],
                                "aliases": ["CVE-2026-2001"],
                                "max_severity": "9.8",
                            }],
                        }],
                    }],
                }, f)

            findings = {}
            ec = {}
            rt = {}
            from collections import Counter
            ec = Counter()
            report_gen.parse_osv(osv_path, "u24", findings, ec, rt)
            self.assertEqual(len(findings), 1)
            rec = next(iter(findings.values()))
            self.assertEqual(rec["engine_severities"]["osv"], "CRITICAL")
            self.assertEqual(rec["engine_severities"]["osv_ubuntu"], "MEDIUM")

            uinfo = {"is_ubuntu": True, "release": "24.04"}
            # 1) With Canonical SQLite
            with ubuntu_status.UbuntuStatusDB(db_path=db_path) as db:
                sev1, src1 = report_gen.resolve_unified_severity(rec, uinfo, db)
            self.assertEqual((sev1, src1), ("MEDIUM", "canonical"))

            # 2) Without Canonical SQLite -> falls back to osv_ubuntu (still Canonical, not NVD 9.8 CRITICAL!)
            sev2, src2 = report_gen.resolve_unified_severity(rec, uinfo, None)
            self.assertEqual((sev2, src2), ("MEDIUM", "canonical"))

    def test_non_ubuntu_fixed_precedence_grype_trivy_osv_not_max(self):
        # Grype=LOW, Trivy=HIGH, OSV=CRITICAL -> must pick LOW from grype, NEVER max() CRITICAL
        findings = {}
        report_gen._merge_finding(
            findings,
            target="rocky9", cid="CVE-2026-3001", pkg="openssl", ver="3.0.7-1",
            fixed_ver="3.0.7-2", is_fixed=True, sev="CRITICAL", eco="redhat",
            engine="osv", title="osv crit",
        )
        report_gen._merge_finding(
            findings,
            target="rocky9", cid="CVE-2026-3001", pkg="openssl", ver="3.0.7-1",
            fixed_ver="3.0.7-2", is_fixed=True, sev="HIGH", eco="redhat",
            engine="trivy", title="trivy high",
        )
        report_gen._merge_finding(
            findings,
            target="rocky9", cid="CVE-2026-3001", pkg="openssl", ver="3.0.7-1",
            fixed_ver="3.0.7-2", is_fixed=True, sev="LOW", eco="redhat",
            engine="grype", title="grype low",
        )
        rec = next(iter(findings.values()))
        self.assertEqual(rec["engine_severities"], {"osv": "CRITICAL", "trivy": "HIGH", "grype": "LOW"})

        # Non-Ubuntu RPM
        self.assertEqual(
            report_gen.resolve_unified_severity(rec, {"is_ubuntu": False, "release": ""}, None),
            ("LOW", "grype"),
        )

        # PyPI package on Ubuntu host (eco_group != 'deb') also uses Grype > Trivy > OSV, not Canonical
        pypi_rec = {
            "id": "CVE-2026-3002",
            "eco_group": "pypi",
            "source_package": "django",
            "engine_severities": {"trivy": "MEDIUM", "osv": "CRITICAL", "osv_ubuntu": "high"},
        }
        self.assertEqual(
            report_gen.resolve_unified_severity(pypi_rec, {"is_ubuntu": True, "release": "24.04"}, None),
            ("MEDIUM", "trivy"),
        )

        # Only OSV available
        osv_only = {
            "id": "CVE-2026-3003",
            "eco_group": "apk",
            "source_package": "busybox",
            "engine_severities": {"osv": "HIGH"},
        }
        self.assertEqual(
            report_gen.resolve_unified_severity(osv_only, {"is_ubuntu": False, "release": ""}, None),
            ("HIGH", "osv"),
        )

    def test_canonical_untriaged_or_missing_falls_back_to_engines_not_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            tar_path = os.path.join(tmp, "osv.tar.xz")
            db_path = os.path.join(tmp, "status.sqlite")
            _build_osv_tar(
                tar_path,
                {
                    "osv/cve/2026/UBUNTU-CVE-2026-4001.json": {
                        "id": "UBUNTU-CVE-2026-4001",
                        "upstream": ["CVE-2026-4001"],
                        "modified": "2026-12-23T00:00:00Z",
                        "severity": [{"type": "Ubuntu", "score": "untriaged"}],
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "vim"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
                        }],
                    },
                },
                compression="xz",
            )
            ubuntu_status.update(db_path=db_path, from_tar=tar_path)

            uinfo = {"is_ubuntu": True, "release": "24.04"}
            with ubuntu_status.UbuntuStatusDB(db_path=db_path) as db:
                # 1) Canonical is untriaged & osv_ubuntu is untriaged -> falls back to Grype > Trivy > OSV
                rec1 = {
                    "id": "CVE-2026-4001",
                    "eco_group": "deb",
                    "source_package": "vim",
                    "engine_severities": {
                        "osv_ubuntu": "untriaged",
                        "trivy": "HIGH",
                        "grype": "MEDIUM",
                        "osv": "CRITICAL",
                    },
                }
                self.assertEqual(report_gen.resolve_unified_severity(rec1, uinfo, db), ("MEDIUM", "grype"))

                # 2) Canonical record missing -> falls back to Trivy when Grype is UNKNOWN
                rec2 = {
                    "id": "CVE-2026-9999",
                    "eco_group": "deb",
                    "source_package": "nano",
                    "engine_severities": {
                        "grype": "UNKNOWN",
                        "trivy": "LOW",
                        "osv": "HIGH",
                    },
                }
                self.assertEqual(report_gen.resolve_unified_severity(rec2, uinfo, db), ("LOW", "trivy"))

                # 3) All missing / untriaged / UNKNOWN -> ("UNKNOWN", "unknown")
                rec3 = {
                    "id": "CVE-2026-4001",
                    "eco_group": "deb",
                    "source_package": "vim",
                    "engine_severities": {"osv_ubuntu": "", "grype": "UNKNOWN", "trivy": ""},
                }
                self.assertEqual(report_gen.resolve_unified_severity(rec3, uinfo, db), ("UNKNOWN", "unknown"))

    def test_canonical_sqlite_overrides_engines_even_without_osv_ubuntu(self):
        """Mutation guard (a): Canonical SQLite priority='low' must beat Grype=HIGH/OSV=CRITICAL without osv_ubuntu."""
        with tempfile.TemporaryDirectory() as tmp:
            tar_path = os.path.join(tmp, "osv.tar.xz")
            db_path = os.path.join(tmp, "status.sqlite")
            _build_osv_tar(
                tar_path,
                {
                    "osv/cve/2026/UBUNTU-CVE-2026-4099.json": {
                        "id": "UBUNTU-CVE-2026-4099",
                        "upstream": ["CVE-2026-4099"],
                        "modified": "2026-12-23T00:00:00Z",
                        "severity": [{"type": "Ubuntu", "score": "low"}],
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "curl"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "8.5.0-2"}]}],
                        }],
                    },
                },
                compression="xz",
            )
            ubuntu_status.update(db_path=db_path, from_tar=tar_path)

            rec = {
                "id": "CVE-2026-4099",
                "eco_group": "deb",
                "source_package": "curl",
                "engine_severities": {"grype": "HIGH", "osv": "CRITICAL"},
            }
            uinfo = {"is_ubuntu": True, "release": "24.04"}
            with ubuntu_status.UbuntuStatusDB(db_path=db_path) as db:
                sev, src = report_gen.resolve_unified_severity(rec, uinfo, db)
            self.assertEqual((sev, src), ("LOW", "canonical"))


class TestCsvHtmlAndSchemaVersion3(unittest.TestCase):
    """Verify CSV SeveritySource column, HTML labels/notices, and schema_version 3 mismatch guard."""

    def test_end_to_end_csv_html_and_schema_v3_diff(self):
        with tempfile.TemporaryDirectory() as tmp:
            tar_path = os.path.join(tmp, "osv.tar.xz")
            db_path = os.path.join(tmp, "status.sqlite")
            _build_osv_tar(
                tar_path,
                {
                    "osv/cve/2026/UBUNTU-CVE-2026-5001.json": {
                        "id": "UBUNTU-CVE-2026-5001",
                        "upstream": ["CVE-2026-5001"],
                        "modified": "2026-12-23T00:00:00Z",
                        "severity": [{"type": "Ubuntu", "score": "medium"}],
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "curl"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "8.5.0-2"}]}],
                            "ecosystem_specific": {"availability": "No subscription required"},
                        }],
                    },
                    "osv/cve/2026/UBUNTU-CVE-2026-5002.json": {
                        "id": "UBUNTU-CVE-2026-5002",
                        "upstream": ["CVE-2026-5002"],
                        "modified": "2026-12-23T00:00:00Z",
                        "severity": [{"type": "Ubuntu", "score": "untriaged"}],
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "bash"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
                        }],
                    },
                },
                compression="xz",
            )
            ubuntu_status.update(db_path=db_path, from_tar=tar_path)

            reports_root = os.path.join(tmp, "reports")
            v2_dir = os.path.join(reports_root, "20261222-100000")
            cur_dir = os.path.join(reports_root, "20261224-100000")
            os.makedirs(v2_dir, exist_ok=True)
            v2_sum_path = os.path.join(v2_dir, "summary.json")
            with open(v2_sum_path, "w", encoding="utf-8") as f:
                json.dump({
                    "schema_version": 2,
                    "generated_at": "2026-12-22 10:00:00 CST (+0800)",
                    "report_dir": "20261222-100000",
                    "targets": ["u24", "rocky9"],
                    "target_meta": {
                        "u24": {"target_uid": "uid-u24", "kind": "host-collected"},
                        "rocky9": {"target_uid": "uid-rocky9", "kind": "host-collected"},
                    },
                    "active_keys": ["u24|CVE-2026-5001|deb|curl"],
                    "excepted_keys": [],
                    "key_meta": {
                        "u24|CVE-2026-5001|deb|curl": {
                            "target": "u24", "id": "CVE-2026-5001", "package": "curl", "severity": "CRITICAL", "fixed": True,
                        },
                    },
                }, f)

            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            # u24: Canonical medium vs Trivy HIGH + OSV 9.8 CRITICAL; and bash untriaged falling back to Grype LOW
            _write_host(
                cur_dir,
                "u24",
                runtime={"target_uid": "uid-u24", "os_pretty": "Ubuntu 24.04 LTS", "os_id": "ubuntu", "os_version_id": "24.04"},
                trivy_metadata={"OS": {"Family": "ubuntu", "Name": "24.04"}},
                trivy_results=[{
                    "Target": "os",
                    "Type": "ubuntu",
                    "Vulnerabilities": [
                        {"VulnerabilityID": "CVE-2026-5001", "PkgName": "curl", "InstalledVersion": "8.5.0-1", "FixedVersion": "8.5.0-2", "Severity": "HIGH"},
                        {"VulnerabilityID": "CVE-2026-5002", "PkgName": "bash", "InstalledVersion": "5.2-1", "Severity": "CRITICAL"},
                    ],
                }],
                grype_matches=[
                    {
                        "vulnerability": {"id": "CVE-2026-5001", "severity": "High", "fix": {"state": "fixed", "versions": ["8.5.0-2"]}},
                        "artifact": {"name": "curl", "version": "8.5.0-1", "type": "deb", "purl": "pkg:deb/ubuntu/curl@8.5.0-1"},
                    },
                    {
                        "vulnerability": {"id": "CVE-2026-5002", "severity": "Low", "fix": {"state": "wont-fix", "versions": []}},
                        "artifact": {"name": "bash", "version": "5.2-1", "type": "deb", "purl": "pkg:deb/ubuntu/bash@5.2-1"},
                    },
                ],
                osv_results=[{
                    "source": {"path": "var/lib/dpkg/status", "type": "os"},
                    "packages": [{
                        "package": {"name": "curl", "version": "8.5.0-1", "ecosystem": "Ubuntu:24.04", "purl": "pkg:deb/ubuntu/curl@8.5.0-1"},
                        "vulnerabilities": [{
                            "id": "UBUNTU-CVE-2026-5001",
                            "severity": [{"type": "Ubuntu", "score": "medium"}],
                            "affected": [{"package": {"ecosystem": "Ubuntu:24.04", "name": "curl"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "8.5.0-2"}]}]}],
                        }],
                        "groups": [{"ids": ["UBUNTU-CVE-2026-5001"], "aliases": ["CVE-2026-5001"], "max_severity": "9.8"}],
                    }],
                }],
            )

            # rocky9: Trivy HIGH vs OSV CRITICAL (no Grype) -> Trivy wins
            _write_host(
                cur_dir,
                "rocky9",
                runtime={"target_uid": "uid-rocky9", "os_pretty": "Rocky Linux 9.4", "os_id": "rocky", "os_version_id": "9.4"},
                trivy_metadata={"OS": {"Family": "rocky", "Name": "9.4"}},
                trivy_results=[{
                    "Target": "os",
                    "Type": "redhat",
                    "Vulnerabilities": [
                        {"VulnerabilityID": "CVE-2026-5003", "PkgName": "openssl", "InstalledVersion": "3.0.7-1", "FixedVersion": "3.0.7-2", "Severity": "HIGH"},
                    ],
                }],
                osv_results=[{
                    "source": {"path": "os", "type": "os"},
                    "packages": [{
                        "package": {"name": "openssl", "version": "3.0.7-1", "ecosystem": "Rocky Linux:9", "purl": "pkg:rpm/rocky/openssl@3.0.7-1"},
                        "vulnerabilities": [{"id": "CVE-2026-5003", "affected": []}],
                        "groups": [{"ids": ["CVE-2026-5003"], "aliases": [], "max_severity": "9.8"}],
                    }],
                }],
            )

            report_gen.cmd_report(cur_dir, exc_path, prev_source=reports_root, today_str="2026-12-24", ubuntu_db=db_path)

            cur_sum_path = os.path.join(cur_dir, "summary.json")
            with open(cur_sum_path, encoding="utf-8") as f:
                cur_summary = json.load(f)
            with open(os.path.join(cur_dir, "report.html"), encoding="utf-8") as f:
                html_text = f.read()

            # 1) schema_version == 3
            self.assertEqual(report_gen.SCHEMA_VERSION, 3)
            self.assertEqual(cur_summary["schema_version"], 3)

            # 2) CSV last column is SeveritySource and values match precedence
            with open(os.path.join(cur_dir, "findings.csv"), encoding="utf-8-sig", newline="") as f:
                reader = csv.DictReader(f)
                self.assertEqual(reader.fieldnames[-1], "SeveritySource")
                self.assertEqual(reader.fieldnames[-2], "AffectedPackages")
                csv_by_cve = {(r["Target"], r["CVE/ID"]): r for r in reader}

            self.assertEqual(csv_by_cve[("u24", "CVE-2026-5001")]["Severity"], "MEDIUM")
            self.assertEqual(csv_by_cve[("u24", "CVE-2026-5001")]["SeveritySource"], "canonical")
            self.assertEqual(csv_by_cve[("u24", "CVE-2026-5002")]["Severity"], "LOW")
            self.assertEqual(csv_by_cve[("u24", "CVE-2026-5002")]["SeveritySource"], "grype")
            self.assertEqual(csv_by_cve[("rocky9", "CVE-2026-5003")]["Severity"], "HIGH")
            self.assertEqual(csv_by_cve[("rocky9", "CVE-2026-5003")]["SeveritySource"], "trivy")

            # 3) HTML overview & detail tabs both display Canonical vs NVD notice + table shows sources
            expected_notice = "Ubuntu 套件採用 Canonical 評級，可能與 NVD 分數不同"
            ov_start = html_text.find('id="tab-overview"')
            ov_end = html_text.find('id="tab-hosts"')
            det_start = html_text.find('id="tab-details"')
            det_end = html_text.find('id="tab-diff"')
            self.assertIn(expected_notice, html_text[ov_start:ov_end])
            self.assertIn(expected_notice, html_text[det_start:det_end])

            probe = """
renderTable();
console.log(JSON.stringify({ tbodyHtml: _els['tbody'].innerHTML }));
"""
            res = _run_report_js_probe(tmp, html_text, probe)
            self.assertIn("Canonical", res["tbodyHtml"])
            self.assertIn("Grype", res["tbodyHtml"])
            self.assertIn("Trivy", res["tbodyHtml"])
            self.assertIn("嚴重度來源", res["tbodyHtml"])

            # 4) schema_version=3 vs schema_version=2 comparison triggers mismatch warning (backend + cmd_diff + JS)
            diff_res = report_gen.build_per_host_diff(cur_summary, reports_root)
            self.assertTrue(diff_res["schema_mismatch"])
            self.assertEqual(diff_res["matched"], [])
            self.assertIn("計算方式已更新", diff_res["schema_mismatch_message"])

            diff_out = os.path.join(tmp, "diff_out")
            report_gen.cmd_diff(v2_sum_path, cur_sum_path, diff_out)
            with open(os.path.join(diff_out, "diff.html"), encoding="utf-8") as f:
                diff_html = f.read()
            self.assertIn(report_gen.SCHEMA_MISMATCH_MSG, diff_html)
            self.assertNotIn("已解決", diff_html)

            node_bin = shutil.which("node")
            self.assertIsNotNone(node_bin)
            script_src = _extract_script_block(html_text)
            start_idx = script_src.find("function summaryHasEngines(")
            end_idx = script_src.find("if (window.location.protocol !== 'file:')")
            diff_funcs = script_src[start_idx:end_idx]
            with open(v2_sum_path, encoding="utf-8") as f:
                v2_doc = json.load(f)
            rep_data = _extract_embedded_data(html_text)
            harness = f"""
const _mkEl = () => ({{ textContent: '', innerHTML: '', value: '', style: {{}} }});
const diffBox = _mkEl(), diffSelect = _mkEl(), diffEng = _mkEl(), diffFile = _mkEl();
const diffCurWrap = _mkEl(), diffCurFile = _mkEl(), diffReset = _mkEl(), diffStatus = _mkEl();
const DEFAULT_DIFF_EMPTY = 'EMPTY';
let cachedCurSummary = null, selectedBaseDoc = null, selectedBaseLabel = '';
const DATA = {json.dumps(rep_data, ensure_ascii=False)};
const esc = s => String(s ?? '').replace(/[&<>\"']/g, c => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]));
{diff_funcs}
const res = computeHostDiffs({json.dumps(cur_summary, ensure_ascii=False)}, {json.dumps(v2_doc, ensure_ascii=False)}, '');
console.log(JSON.stringify(res));
"""
            js_run = os.path.join(tmp, "run_v3_v2_diff.js")
            with open(js_run, "w", encoding="utf-8") as f:
                f.write(harness)
            proc = subprocess.run([node_bin, js_run], capture_output=True, text=True, check=True)
            js_diff = json.loads(proc.stdout)
            self.assertTrue(js_diff["schema_mismatch"])
            self.assertEqual(js_diff["matched"], [])


if __name__ == "__main__":
    unittest.main()
