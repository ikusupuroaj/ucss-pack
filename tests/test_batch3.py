#!/usr/bin/env python3
"""Unit tests for Batch 3: P0-1 (Canonical official Ubuntu OSV index & fix status) and P1-4 (dynamic Ubuntu release EOL)."""
import csv
import io
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
PACK_DIR = os.path.dirname(TESTS_DIR)
SCANPACK_SH = os.path.join(PACK_DIR, "scanpack.sh")

if PACK_DIR not in sys.path:
    sys.path.insert(0, PACK_DIR)

import report_gen  # noqa: E402
import ubuntu_status  # noqa: E402
import web_console  # noqa: E402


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


def _build_osv_tar(tar_path: str, files_map: dict, compression: str = ""):
    mode = f"w:{compression}" if compression else "w"
    with tarfile.open(tar_path, mode) as tf:
        for arc_name, payload in files_map.items():
            raw = payload if isinstance(payload, bytes) else json.dumps(payload, ensure_ascii=False).encode("utf-8")
            ti = tarfile.TarInfo(arc_name)
            ti.size = len(raw)
            tf.addfile(ti, io.BytesIO(raw))


def _write_host(
    rep_dir: str,
    name: str,
    *,
    kind: str = "host-collected",
    src: str = "",
    runtime: dict = None,
    trivy_vulns: list = None,
    trivy_results: list = None,
    trivy_metadata: dict = None,
    grype_matches: list = None,
    osv_results: list = None,
    sbom_components: list = None,
    sbom_metadata_comp: dict = None,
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

    trivy_doc = {
        "SchemaVersion": 2,
        "ArtifactName": name,
        "Results": trivy_results if trivy_results is not None else [
            {"Target": "var/lib/dpkg/status", "Type": "ubuntu", "Vulnerabilities": trivy_vulns or []}
        ],
    }
    if trivy_metadata is not None:
        trivy_doc["Metadata"] = trivy_metadata
    with open(os.path.join(raw_dir, f"{name}-trivy.json"), "w", encoding="utf-8") as f:
        json.dump(trivy_doc, f)

    sbom_doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": sbom_components or [],
    }
    if sbom_metadata_comp is not None:
        sbom_doc["metadata"] = {"component": sbom_metadata_comp}
    with open(os.path.join(raw_dir, f"{name}.cdx.json"), "w", encoding="utf-8") as f:
        json.dump(sbom_doc, f)

    with open(os.path.join(raw_dir, f"{name}-grype.json"), "w", encoding="utf-8") as f:
        json.dump({"descriptor": {"name": "grype"}, "matches": grype_matches or []}, f)

    with open(os.path.join(raw_dir, f"{name}-osv.json"), "w", encoding="utf-8") as f:
        json.dump({"results": osv_results or []}, f)


class TestBatch3UbuntuStatusIndex(unittest.TestCase):
    """Tests for ubuntu_status.py indexing, exact ecosystem matching, atomic failure protection, and CLI."""

    def test_exact_ecosystem_matching_no_cross_version_no_fips(self):
        with tempfile.TemporaryDirectory() as tmp:
            tar_path = os.path.join(tmp, "osv.tar.xz")
            db_path = os.path.join(tmp, "status.sqlite")
            _build_osv_tar(
                tar_path,
                {
                    "osv/cve/2026/UBUNTU-CVE-2026-1000.json": {
                        "id": "UBUNTU-CVE-2026-1000",
                        "upstream": ["CVE-2026-1000"],
                        "modified": "2026-12-23T12:00:00Z",
                        "severity": [{"type": "Ubuntu", "score": "high"}],
                        "affected": [
                            {
                                "package": {"ecosystem": "Ubuntu:20.04:LTS", "name": "git"},
                                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:2.25.1-1ubuntu3.14"}]}],
                                "ecosystem_specific": {"availability": "No subscription required"},
                            },
                            {
                                "package": {"ecosystem": "Ubuntu:Pro:20.04:LTS", "name": "git"},
                                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:2.25.1-1ubuntu3.14+esm1"}]}],
                                "ecosystem_specific": {"availability": "Available with Ubuntu Pro (Infra-only): https://ubuntu.com/pro"},
                            },
                            {
                                "package": {"ecosystem": "Ubuntu:Pro:FIPS:20.04:LTS", "name": "git"},
                                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:2.25.1-1ubuntu3.14+fips1"}]}],
                                "ecosystem_specific": {"availability": "Available with Ubuntu Pro (FIPS)"},
                            },
                            {
                                "package": {"ecosystem": "Ubuntu:Pro:FIPS-updates:20.04:LTS", "name": "git"},
                                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:2.25.1-1ubuntu3.14+fips2"}]}],
                                "ecosystem_specific": {"availability": "Available with Ubuntu Pro (FIPS-updates)"},
                            },
                            {
                                "package": {"ecosystem": "Ubuntu:22.04:LTS", "name": "git"},
                                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:2.34.1-1ubuntu1.11"}]}],
                                "ecosystem_specific": {"availability": "No subscription required"},
                            },
                            {
                                "package": {"ecosystem": "Ubuntu:25.10", "name": "git"},
                                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:2.48.1-0ubuntu1.1"}]}],
                                "ecosystem_specific": {"availability": "No subscription required"},
                            },
                            {
                                "package": {"ecosystem": "Ubuntu:25.10:LTS", "name": "git"},
                                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "9.9.9-bad"}]}],
                                "ecosystem_specific": {"availability": "No subscription required"},
                            },
                        ],
                    },
                    # Non-CVE entries must be ignored
                    "osv/usn/USN-9999-1.json": {"id": "USN-9999-1", "modified": "2026-12-23T00:00:00Z"},
                    "osv/lsn/LSN-0001-1.json": {"id": "LSN-0001-1", "modified": "2026-12-23T00:00:00Z"},
                },
                compression="xz",
            )

            meta = ubuntu_status.update(db_path=db_path, from_tar=tar_path)
            self.assertEqual(meta["cve_files_count"], 1)
            self.assertEqual(meta["data_date"], "2026-12-23")

            with ubuntu_status.UbuntuStatusDB(db_path=db_path) as db:
                self.assertEqual(db.release_to_ecosystems("20.04"), ("Ubuntu:20.04:LTS", "Ubuntu:Pro:20.04:LTS"))
                self.assertEqual(db.release_to_ecosystems("25.10"), ("Ubuntu:25.10", "Ubuntu:Pro:25.10"))
                self.assertEqual(db.release_to_ecosystems("99.99"), ())

                recs_20 = db.lookup("20.04", "git", "CVE-2026-1000")
                ecos_20 = {r["ecosystem"] for r in recs_20}
                self.assertEqual(ecos_20, {"Ubuntu:20.04:LTS", "Ubuntu:Pro:20.04:LTS"})
                self.assertFalse(any("FIPS" in e for e in ecos_20))

                recs_25 = db.lookup("25.10", "git", "CVE-2026-1000")
                ecos_25 = {r["ecosystem"] for r in recs_25}
                self.assertEqual(ecos_25, {"Ubuntu:25.10"})

                # Unknown release returns nothing
                self.assertEqual(db.lookup("99.99", "git", "CVE-2026-1000"), [])

                # Stored meta fields check
                m = db.get_meta()
                for k in ("source_url", "updated_at", "data_date", "max_modified", "cve_files_count", "rows_count", "tar_size_bytes"):
                    self.assertIn(k, m)
                    self.assertTrue(m[k])

    def test_update_failure_preserves_existing_db_and_cleans_temp(self):
        with tempfile.TemporaryDirectory() as tmp:
            good_tar = os.path.join(tmp, "good.tar.xz")
            bad_tar = os.path.join(tmp, "bad.tar.xz")
            db_path = os.path.join(tmp, "status.sqlite")

            _build_osv_tar(
                good_tar,
                {
                    "osv/cve/2026/UBUNTU-CVE-2026-2000.json": {
                        "id": "UBUNTU-CVE-2026-2000",
                        "modified": "2026-12-23T00:00:00Z",
                        "severity": [{"type": "Ubuntu", "score": "medium"}],
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "curl"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "8.5.0-2ubuntu10.2"}]}],
                            "ecosystem_specific": {"availability": "No subscription required"},
                        }],
                    }
                },
                compression="xz",
            )
            ubuntu_status.update(db_path=db_path, from_tar=good_tar)

            # Case 1: invalid JSON inside tar -> must fail & preserve old DB
            _build_osv_tar(
                bad_tar,
                {"osv/cve/2026/UBUNTU-CVE-2026-9999.json": b"{invalid json"},
                compression="xz",
            )
            with self.assertRaises(Exception):
                ubuntu_status.update(db_path=db_path, from_tar=bad_tar)

            # Case 2: truncated/corrupt archive -> must fail & preserve old DB
            corrupt_tar = os.path.join(tmp, "corrupt.tar.xz")
            with open(corrupt_tar, "wb") as f:
                f.write(b"not a tar.xz archive")
            with self.assertRaises(Exception):
                ubuntu_status.update(db_path=db_path, from_tar=corrupt_tar)

            # Case 3: non-HTTPS URL rejected
            with self.assertRaises(ValueError):
                ubuntu_status.update(db_path=db_path, url="http://security-metadata.canonical.com/osv/osv-all.tar.xz")

            # Original DB remains completely intact and no .tmp_status_ files left behind
            leftovers = [fn for fn in os.listdir(tmp) if fn.startswith(".tmp_status_")]
            self.assertEqual(leftovers, [])
            with ubuntu_status.UbuntuStatusDB(db_path=db_path) as db:
                self.assertTrue(db.is_available())
                recs = db.lookup("24.04", "curl", "CVE-2026-2000")
                self.assertEqual(len(recs), 1)
                self.assertEqual(recs[0]["fixed"], "8.5.0-2ubuntu10.2")

    def test_scanpack_run_update_selected_warns_on_ubuntu_update_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = os.path.join(tmp, "cache")
            os.makedirs(os.path.join(cache_dir, "ubuntu"), exist_ok=True)
            good_tar = os.path.join(tmp, "good.tar.xz")
            db_path = os.path.join(cache_dir, "ubuntu", "status.sqlite")
            _build_osv_tar(
                good_tar,
                {
                    "osv/cve/2026/UBUNTU-CVE-2026-2000.json": {
                        "id": "UBUNTU-CVE-2026-2000",
                        "modified": "2026-12-23T00:00:00Z",
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "curl"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "8.5.0-2ubuntu10.2"}]}],
                        }],
                    }
                },
                compression="xz",
            )
            ubuntu_status.update(db_path=db_path, from_tar=good_tar)

            bin_dir = os.path.join(tmp, "bin")
            os.makedirs(bin_dir, exist_ok=True)
            # Create a dummy osv-scanner executable that succeeds and matches latest version check
            env = os.environ.copy()
            env.update({
                "SCANPACK_BIN_DIR": bin_dir,
                "SCANPACK_CACHE_DIR": cache_dir,
                "SCANPACK_REPORT_ROOT": os.path.join(tmp, "reports"),
                "SCANPACK_EXC_DIR": os.path.join(tmp, "exceptions"),
                "SCANPACK_WORK_DIR": os.path.join(tmp, "work"),
                "SCANPACK_COLLECTED_DIR": os.path.join(tmp, "collected"),
                "SCANPACK_IMAGES_DIR": os.path.join(tmp, "images"),
                "SCANPACK_INVENTORY_DIR": os.path.join(tmp, "inventory"),
                "SCANPACK_LIB_ONLY": "1",
                "UCSS_UBUNTU_DB": db_path,
            })
            # Override install_or_update_binary & force python3 ubuntu_status failure via bad URL or stub
            stub_dir = os.path.join(tmp, "py_stub")
            os.makedirs(stub_dir, exist_ok=True)
            # Test directly with mocked install_or_update_binary and failing ubuntu_status.py invocation
            bash_cmd = (
                f'source "{SCANPACK_SH}"; '
                'install_or_update_binary() { echo "[mock] skip $1"; }; '
                'python3() { if [[ "$*" == *"ubuntu_status.py"* ]]; then echo "mock network error" >&2; return 1; fi; command python3 "$@"; }; '
                'run_update_selected "osv"'
            )
            proc = subprocess.run(["bash", "-c", bash_cmd], env=env, text=True, capture_output=True)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("[失敗] Canonical Ubuntu 官方漏洞狀態索引更新失敗", proc.stdout)
            self.assertIn("[警告] Canonical Ubuntu 官方漏洞狀態索引更新失敗", proc.stdout)
            # Existing DB must still work
            with ubuntu_status.UbuntuStatusDB(db_path=db_path) as db:
                self.assertTrue(db.is_available())
                self.assertEqual(len(db.lookup("24.04", "curl", "CVE-2026-2000")), 1)


class TestBatch3DpkgVerCmpAndTraps(unittest.TestCase):
    """Tests for dpkg_ver_cmp (Policy §5.6.12) and P0-1's three traps."""

    def test_dpkg_ver_cmp_policy_5_6_12(self):
        # Epoch handling
        self.assertEqual(report_gen.dpkg_ver_cmp("1:1.0-1", "2.0-1"), 1)
        self.assertEqual(report_gen.dpkg_ver_cmp("0:1.0-1", "1.0-1"), 0)
        self.assertEqual(report_gen.dpkg_ver_cmp("1:2.25.1-1ubuntu3.13", "1:2.25.1-1ubuntu3.14+esm1"), -1)

        # Tilde (~) sorts before everything including end-of-string
        self.assertEqual(report_gen.dpkg_ver_cmp("1.0~~", "1.0~"), -1)
        self.assertEqual(report_gen.dpkg_ver_cmp("1.0~", "1.0"), -1)
        self.assertEqual(report_gen.dpkg_ver_cmp("1.0~rc1", "1.0"), -1)
        self.assertEqual(report_gen.dpkg_ver_cmp("2:11.3.0-2ubuntu0~ubuntu20.04.7", "2:11.3.0-2ubuntu0~ubuntu20.04.8+esm1"), -1)
        self.assertEqual(report_gen.dpkg_ver_cmp("2:11.3.0-2ubuntu0~ubuntu20.04.8", "2:11.3.0-2ubuntu0~ubuntu20.04.8+esm1"), -1)

        # Numeric vs lexical and leading zeros
        self.assertEqual(report_gen.dpkg_ver_cmp("1.0-01", "1.0-1"), 0)
        self.assertEqual(report_gen.dpkg_ver_cmp("5.4.0-1133.140", "5.4.0-1146.155"), -1)
        self.assertEqual(report_gen.dpkg_ver_cmp("1:9.18.30-0ubuntu0.20.04.2", "1:9.16.48-0ubuntu0.20.04.1"), 1)
        # Letters sort before '+' per Debian Policy
        self.assertEqual(report_gen.dpkg_ver_cmp("1.0ubuntu1", "1.0+esm1"), -1)

    def test_trap1_ubuntu_grype_wont_fix_overridden_by_official_pro(self):
        with tempfile.TemporaryDirectory() as tmp:
            tar_path = os.path.join(tmp, "osv.tar.xz")
            db_path = os.path.join(tmp, "status.sqlite")
            _build_osv_tar(
                tar_path,
                {
                    "osv/cve/2025/UBUNTU-CVE-2025-48384.json": {
                        "id": "UBUNTU-CVE-2025-48384",
                        "upstream": ["CVE-2025-48384"],
                        "modified": "2026-12-23T00:00:00Z",
                        "severity": [{"type": "Ubuntu", "score": "high"}],
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:Pro:20.04:LTS", "name": "git"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:2.25.1-1ubuntu3.14+esm1"}]}],
                            "ecosystem_specific": {"availability": "Available with Ubuntu Pro (Infra-only): https://ubuntu.com/pro"},
                        }],
                    }
                },
                compression="xz",
            )
            ubuntu_status.update(db_path=db_path, from_tar=tar_path)

            rep_dir = os.path.join(tmp, "20261224-100001")
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            _write_host(
                rep_dir,
                "u20",
                runtime={"os_pretty": "Ubuntu 20.04.6 LTS", "kernel_running": "5.4.0-1133-kvm"},
                trivy_metadata={"OS": {"Family": "ubuntu", "Name": "20.04"}},
                grype_matches=[{
                    "vulnerability": {
                        "id": "CVE-2025-48384",
                        "severity": "High",
                        "fix": {"state": "wont-fix", "versions": []},
                    },
                    "artifact": {
                        "name": "git",
                        "version": "1:2.25.1-1ubuntu3.13",
                        "type": "deb",
                        "purl": "pkg:deb/ubuntu/git@1:2.25.1-1ubuntu3.13",
                    },
                }],
            )

            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-24", ubuntu_db=db_path)
            with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                html_text = f.read()
            data = _extract_embedded_data(html_text)
            row = data["rows"][0]
            self.assertEqual(row["fix_status"], "pro")
            self.assertEqual(row["fix_source"], "canonical_osv")
            self.assertTrue(row["fixed"])
            self.assertEqual(row["fixed_version"], "1:2.25.1-1ubuntu3.14+esm1")
            self.assertIn("wont-fix", row["engine_fix_summary"])
            self.assertIn("需 Ubuntu Pro", html_text)
            self.assertIn("wont-fix", html_text)

    def test_trap2_kernel_binary_uses_source_package_and_source_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            tar_path = os.path.join(tmp, "osv.tar.xz")
            db_path = os.path.join(tmp, "status.sqlite")
            _build_osv_tar(
                tar_path,
                {
                    "osv/cve/2026/UBUNTU-CVE-2026-31431.json": {
                        "id": "UBUNTU-CVE-2026-31431",
                        "upstream": ["CVE-2026-31431"],
                        "modified": "2026-12-23T00:00:00Z",
                        "severity": [{"type": "Ubuntu", "score": "high"}],
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:Pro:20.04:LTS", "name": "linux-kvm"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.4.0-1146.155"}]}],
                            "ecosystem_specific": {"availability": "Available with Ubuntu Pro (Infra-only): https://ubuntu.com/pro"},
                        }],
                    }
                },
                compression="xz",
            )
            ubuntu_status.update(db_path=db_path, from_tar=tar_path)

            rep_dir = os.path.join(tmp, "20261224-100002")
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            rootfs = os.path.join(tmp, "collected", "u20")
            os.makedirs(os.path.join(rootfs, "etc"), exist_ok=True)
            os.makedirs(os.path.join(rootfs, "var", "lib", "dpkg"), exist_ok=True)
            with open(os.path.join(rootfs, "etc", "os-release"), "w", encoding="utf-8") as f:
                f.write('ID=ubuntu\nVERSION_ID="20.04"\n')
            with open(os.path.join(rootfs, "var", "lib", "dpkg", "status"), "w", encoding="utf-8") as f:
                f.write(
                    "Package: linux-modules-5.4.0-1133-kvm\n"
                    "Status: install ok installed\n"
                    "Version: 5.4.0-1133.140\n"
                    "Source: linux-kvm\n"
                )

            _write_host(
                rep_dir,
                "u20",
                src=rootfs,
                runtime={"os_pretty": "Ubuntu 20.04.6 LTS", "kernel_running": "5.4.0-1133-kvm"},
                grype_matches=[{
                    "vulnerability": {
                        "id": "CVE-2026-31431",
                        "severity": "High",
                        "fix": {"state": "wont-fix", "versions": []},
                    },
                    "artifact": {
                        "name": "linux-modules-5.4.0-1133-kvm",
                        "version": "5.4.0-1133.140",
                        "type": "deb",
                        "purl": "pkg:deb/ubuntu/linux-modules-5.4.0-1133-kvm@5.4.0-1133.140",
                    },
                }],
            )

            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-24", ubuntu_db=db_path)
            with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                data = _extract_embedded_data(f.read())
            row = data["rows"][0]
            self.assertEqual(row["source_package"], "linux-kvm")
            self.assertEqual(row["fix_status"], "pro")
            self.assertTrue(row["fixed"])
            self.assertEqual(row["fixed_version"], "5.4.0-1146.155")

    def test_trap3_linux_meta_excluded_from_version_comparison(self):
        with tempfile.TemporaryDirectory() as tmp:
            tar_path = os.path.join(tmp, "osv.tar.xz")
            db_path = os.path.join(tmp, "status.sqlite")
            _build_osv_tar(
                tar_path,
                {
                    "osv/cve/2025/UBUNTU-CVE-2025-38352.json": {
                        "id": "UBUNTU-CVE-2025-38352",
                        "upstream": ["CVE-2025-38352"],
                        "modified": "2026-12-23T00:00:00Z",
                        "severity": [{"type": "Ubuntu", "score": "high"}],
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:Pro:20.04:LTS", "name": "linux-kvm"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.4.0-1139.148"}]}],
                            "ecosystem_specific": {"availability": "Available with Ubuntu Pro (Infra-only): https://ubuntu.com/pro"},
                        }],
                    }
                },
                compression="xz",
            )
            ubuntu_status.update(db_path=db_path, from_tar=tar_path)

            rep_dir = os.path.join(tmp, "20261224-100003")
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            rootfs = os.path.join(tmp, "collected", "u20")
            os.makedirs(os.path.join(rootfs, "etc"), exist_ok=True)
            os.makedirs(os.path.join(rootfs, "var", "lib", "dpkg"), exist_ok=True)
            with open(os.path.join(rootfs, "etc", "os-release"), "w", encoding="utf-8") as f:
                f.write('ID=ubuntu\nVERSION_ID="20.04"\n')
            with open(os.path.join(rootfs, "var", "lib", "dpkg", "status"), "w", encoding="utf-8") as f:
                f.write(
                    "Package: linux-image-5.4.0-1133-kvm\n"
                    "Status: install ok installed\n"
                    "Version: 5.4.0-1133.140\n"
                    "Source: linux-signed-kvm (5.4.0-1133.140)\n\n"
                    "Package: linux-image-kvm\n"
                    "Status: install ok installed\n"
                    "Version: 5.4.0.1133.129\n"
                    "Source: linux-meta-kvm\n"
                )

            # Confirm raw dotted meta version would have tricked naive dpkg_ver_cmp!
            self.assertEqual(report_gen.dpkg_ver_cmp("5.4.0.1133.129", "5.4.0-1139.148"), 1)

            _write_host(
                rep_dir,
                "u20",
                src=rootfs,
                runtime={"os_pretty": "Ubuntu 20.04.6 LTS", "kernel_running": "5.4.0-1133-kvm"},
                trivy_vulns=[
                    {
                        "VulnerabilityID": "CVE-2025-38352",
                        "PkgName": "linux-image-5.4.0-1133-kvm",
                        "InstalledVersion": "5.4.0-1133.140",
                        "FixedVersion": "",
                        "Severity": "HIGH",
                    },
                    {
                        "VulnerabilityID": "CVE-2025-38352",
                        "PkgName": "linux-image-kvm",
                        "InstalledVersion": "5.4.0.1133.129",
                        "FixedVersion": "",
                        "Severity": "HIGH",
                    },
                ],
            )
            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-24", ubuntu_db=db_path)
            with open(os.path.join(rep_dir, "summary.json"), encoding="utf-8") as f:
                summary = json.load(f)
            with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                data = _extract_embedded_data(f.read())

            self.assertEqual(summary["kpis"]["active_findings"], 1)
            self.assertEqual(summary["kpis"]["not_affected"], 0)
            row = data["rows"][0]
            self.assertEqual(row["fix_status"], "pro")
            self.assertEqual(row["fixed_version"], "5.4.0-1139.148")

            # Commit 2: when only linux-image-kvm is reported in scanner output, but dpkg/SBOM has
            # installed running kernel linux-image-5.4.0-1133-kvm (5.4.0-1133.140), resolve via installed kernel -> 'pro'
            # (and still NOT falsely marked 'not_affected').
            rep_meta_only = os.path.join(tmp, "20261224-100004")
            _write_host(
                rep_meta_only,
                "u20-meta",
                src=rootfs,
                runtime={"os_pretty": "Ubuntu 20.04.6 LTS", "kernel_running": "5.4.0-1133-kvm"},
                trivy_vulns=[{
                    "VulnerabilityID": "CVE-2025-38352",
                    "PkgName": "linux-image-kvm",
                    "InstalledVersion": "5.4.0.1133.129",
                    "FixedVersion": "",
                    "Severity": "HIGH",
                }],
            )
            report_gen.cmd_report(rep_meta_only, exc_path, today_str="2026-12-24", ubuntu_db=db_path)
            with open(os.path.join(rep_meta_only, "report.html"), encoding="utf-8") as f:
                data_meta = _extract_embedded_data(f.read())
            self.assertEqual(data_meta["rows"][0]["fix_status"], "pro")

            # If NO installed running kernel package exists in dpkg/SBOM, fallback remains 'unknown'
            rootfs_no_kernel = os.path.join(tmp, "collected", "u20-no-kernel")
            os.makedirs(os.path.join(rootfs_no_kernel, "etc"), exist_ok=True)
            os.makedirs(os.path.join(rootfs_no_kernel, "var", "lib", "dpkg"), exist_ok=True)
            with open(os.path.join(rootfs_no_kernel, "etc", "os-release"), "w", encoding="utf-8") as f:
                f.write('ID=ubuntu\nVERSION_ID="20.04"\n')
            with open(os.path.join(rootfs_no_kernel, "var", "lib", "dpkg", "status"), "w", encoding="utf-8") as f:
                f.write(
                    "Package: linux-image-kvm\n"
                    "Status: install ok installed\n"
                    "Version: 5.4.0.1133.129\n"
                    "Source: linux-meta-kvm\n"
                )
            rep_meta_fallback = os.path.join(tmp, "20261224-100005")
            _write_host(
                rep_meta_fallback,
                "u20-meta-fallback",
                src=rootfs_no_kernel,
                runtime={"os_pretty": "Ubuntu 20.04.6 LTS", "kernel_running": "5.4.0-1133-kvm"},
                trivy_vulns=[{
                    "VulnerabilityID": "CVE-2025-38352",
                    "PkgName": "linux-image-kvm",
                    "InstalledVersion": "5.4.0.1133.129",
                    "FixedVersion": "",
                    "Severity": "HIGH",
                }],
            )
            report_gen.cmd_report(rep_meta_fallback, exc_path, today_str="2026-12-24", ubuntu_db=db_path)
            with open(os.path.join(rep_meta_fallback, "report.html"), encoding="utf-8") as f:
                data_meta_fb = _extract_embedded_data(f.read())
            self.assertEqual(data_meta_fb["rows"][0]["fix_status"], "unknown")

    def test_multiple_versions_same_source_must_all_meet_fixed_for_not_affected(self):
        with tempfile.TemporaryDirectory() as tmp:
            tar_path = os.path.join(tmp, "osv.tar.xz")
            db_path = os.path.join(tmp, "status.sqlite")
            _build_osv_tar(
                tar_path,
                {
                    "osv/cve/2026/UBUNTU-CVE-2026-3001.json": {
                        "id": "UBUNTU-CVE-2026-3001",
                        "upstream": ["CVE-2026-3001"],
                        "modified": "2026-12-23T00:00:00Z",
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "foo"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0-2"}]}],
                            "ecosystem_specific": {"availability": "No subscription required"},
                        }],
                    }
                },
                compression="xz",
            )
            ubuntu_status.update(db_path=db_path, from_tar=tar_path)

            rep_dir = os.path.join(tmp, "20261224-100005")
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            rootfs = os.path.join(tmp, "collected", "u24")
            os.makedirs(os.path.join(rootfs, "etc"), exist_ok=True)
            os.makedirs(os.path.join(rootfs, "var", "lib", "dpkg"), exist_ok=True)
            with open(os.path.join(rootfs, "etc", "os-release"), "w", encoding="utf-8") as f:
                f.write('ID=ubuntu\nVERSION_ID="24.04"\n')
            with open(os.path.join(rootfs, "var", "lib", "dpkg", "status"), "w", encoding="utf-8") as f:
                f.write(
                    "Package: foo\nStatus: install ok installed\nVersion: 1.0-1\n\n"
                    "Package: foo-data\nStatus: install ok installed\nVersion: 1.0-3\nSource: foo\n"
                )

            _write_host(
                rep_dir,
                "u24",
                src=rootfs,
                trivy_vulns=[
                    {"VulnerabilityID": "CVE-2026-3001", "PkgName": "foo", "InstalledVersion": "1.0-1", "Severity": "HIGH"},
                    {"VulnerabilityID": "CVE-2026-3001", "PkgName": "foo-data", "InstalledVersion": "1.0-3", "Severity": "HIGH"},
                ],
            )
            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-24", ubuntu_db=db_path)
            with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                data = _extract_embedded_data(f.read())
            self.assertEqual(data["rows"][0]["fix_status"], "available")
            self.assertTrue(data["rows"][0]["fixed"])


class TestBatch3AcceptanceAndP14(unittest.TestCase):
    """Acceptance #6, #8, #16, offline guarantee, non-Ubuntu fallback, and P1-4 dynamic EOL."""

    def test_acceptance_6_bind9_not_affected_vs_bind9_libs_none_and_offline(self):
        with tempfile.TemporaryDirectory() as tmp:
            tar_path = os.path.join(tmp, "osv.tar.xz")
            db_path = os.path.join(tmp, "status.sqlite")
            _build_osv_tar(
                tar_path,
                {
                    "osv/cve/2023/UBUNTU-CVE-2023-50387.json": {
                        "id": "UBUNTU-CVE-2023-50387",
                        "upstream": ["CVE-2023-50387"],
                        "modified": "2026-12-23T00:00:00Z",
                        "severity": [{"type": "Ubuntu", "score": "medium"}],
                        "affected": [
                            {
                                "package": {"ecosystem": "Ubuntu:20.04:LTS", "name": "bind9"},
                                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:9.16.48-0ubuntu0.20.04.1"}]}],
                                "ecosystem_specific": {"availability": "No subscription required"},
                            },
                            {
                                "package": {"ecosystem": "Ubuntu:20.04:LTS", "name": "bind9-libs"},
                                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
                            },
                        ],
                    }
                },
                compression="xz",
            )
            ubuntu_status.update(db_path=db_path, from_tar=tar_path)

            reports_root = os.path.join(tmp, "reports")
            rep_dir = os.path.join(reports_root, "20261224-100006")
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            rootfs = os.path.join(tmp, "collected", "u20")
            os.makedirs(os.path.join(rootfs, "etc"), exist_ok=True)
            os.makedirs(os.path.join(rootfs, "var", "lib", "dpkg"), exist_ok=True)
            with open(os.path.join(rootfs, "etc", "os-release"), "w", encoding="utf-8") as f:
                f.write('ID=ubuntu\nVERSION_ID="20.04"\n')
            with open(os.path.join(rootfs, "var", "lib", "dpkg", "status"), "w", encoding="utf-8") as f:
                f.write(
                    "Package: bind9\nStatus: install ok installed\nVersion: 1:9.18.30-0ubuntu0.20.04.2\n\n"
                    "Package: bind9-libs\nStatus: install ok installed\nVersion: 1:9.11.16+dfsg-3~ubuntu1\n"
                )

            _write_host(
                rep_dir,
                "u20",
                src=rootfs,
                runtime={"os_pretty": "Ubuntu 20.04.6 LTS", "kernel_running": "5.4.0-1133-kvm"},
                grype_matches=[
                    {
                        "vulnerability": {"id": "CVE-2023-50387", "severity": "Medium", "fix": {"state": "wont-fix", "versions": []}},
                        "artifact": {"name": "bind9", "version": "1:9.18.30-0ubuntu0.20.04.2", "type": "deb", "purl": "pkg:deb/ubuntu/bind9@1:9.18.30-0ubuntu0.20.04.2"},
                    },
                    {
                        "vulnerability": {"id": "CVE-2023-50387", "severity": "Medium", "fix": {"state": "wont-fix", "versions": []}},
                        "artifact": {"name": "bind9-libs", "version": "1:9.11.16+dfsg-3~ubuntu1", "type": "deb", "purl": "pkg:deb/ubuntu/bind9-libs@1:9.11.16+dfsg-3~ubuntu1"},
                    },
                ],
            )

            # Enforce zero network access during cmd_report
            with mock.patch("urllib.request.urlopen", side_effect=AssertionError("Network forbidden")):
                report_gen.cmd_report(rep_dir, exc_path, prev_source=reports_root, today_str="2026-12-24", ubuntu_db=db_path)

            with open(os.path.join(rep_dir, "summary.json"), encoding="utf-8") as f:
                summary = json.load(f)
            with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                html_text = f.read()
            data = _extract_embedded_data(html_text)

            self.assertEqual(summary["kpis"]["active_findings"], 1)
            self.assertEqual(summary["kpis"]["not_affected"], 1)
            self.assertEqual(summary["kpis"]["fix_none"], 1)
            self.assertEqual(summary["active_keys"], ["u20|CVE-2023-50387|deb|bind9-libs"])
            self.assertNotIn("u20|CVE-2023-50387|deb|bind9", summary["active_keys"])
            self.assertEqual(summary["db_metadata"]["ubuntu"]["status"], "ok")
            self.assertEqual(summary["db_metadata"]["ubuntu"]["data_date"], "2026-12-23")

            # Both rows remain in findings.csv with Batch 4 trailing 6 columns + SeveritySource in spec order
            with open(os.path.join(rep_dir, "findings.csv"), encoding="utf-8-sig", newline="") as f:
                reader = csv.DictReader(f)
                self.assertEqual(reader.fieldnames[-7:], ["SourcePackage", "FixStatus", "FixSource", "KEV", "KernelState", "AffectedPackages", "SeveritySource"])
                csv_rows = {r["SourcePackage"]: r for r in reader}
            self.assertEqual(csv_rows["bind9"]["FixStatus"], "not_affected")
            self.assertEqual(csv_rows["bind9"]["Fixed"], "no")
            self.assertEqual(csv_rows["bind9-libs"]["FixStatus"], "none")
            self.assertEqual(csv_rows["bind9-libs"]["Fixed"], "no")

            # Both rows in embedded HTML rows so fFixStatus filter can inspect not_affected
            emb = {r["source_package"]: r for r in data["rows"]}
            self.assertEqual(emb["bind9"]["fix_status"], "not_affected")
            self.assertEqual(emb["bind9-libs"]["fix_status"], "none")
            self.assertIn('id="fFixStatus"', html_text)
            self.assertIn("官方判定已修補", html_text)
            self.assertIn("目前沒有修補", html_text)

            # Verify node --check on report.html JS
            node_bin = shutil.which("node")
            self.assertIsNotNone(node_bin)
            js_path = os.path.join(tmp, "report.js")
            with open(js_path, "w", encoding="utf-8") as f:
                f.write(_extract_script_block(html_text))
            chk = subprocess.run([node_bin, "--check", js_path], capture_output=True, text=True)
            self.assertEqual(chk.returncode, 0, msg=chk.stderr)

            # Verify update_reports_index & web_console.list_reports include fix_pro
            with open(os.path.join(reports_root, "index.json"), encoding="utf-8") as f:
                idx = json.load(f)
            self.assertIn("fix_pro", idx[0])
            ctx = web_console.ConsoleContext(
                root_dir=Path(tmp),
                bind="127.0.0.1",
                port=18473,
                token="",
            )
            listed = ctx.list_reports()
            self.assertIn("fix_pro", listed[0])

            # Also verify CLI (--ubuntu-db) & ubuntu_status CLI (lookup / info)
            cli_db_proc = subprocess.run(
                [sys.executable, os.path.join(PACK_DIR, "ubuntu_status.py"), "lookup", "--release", "20.04", "--source", "bind9", "--cve", "CVE-2023-50387", "--db", db_path],
                capture_output=True, text=True, check=True,
            )
            lkp_json = json.loads(cli_db_proc.stdout)
            self.assertTrue(lkp_json["ok"])
            self.assertEqual(len(lkp_json["records"]), 1)

            cli_rep_proc = subprocess.run(
                [sys.executable, os.path.join(PACK_DIR, "report_gen.py"), "report", rep_dir, exc_path, reports_root, "--ubuntu-db", db_path],
                capture_output=True, text=True, check=True,
            )
            self.assertIn("REPORT_OK:", cli_rep_proc.stdout)

            # Verify detect_ubuntu_release priority: os-release > SBOM operating-system > Trivy Metadata.OS
            pri_dir = os.path.join(tmp, "pri_src")
            os.makedirs(os.path.join(pri_dir, "etc"), exist_ok=True)
            with open(os.path.join(pri_dir, "etc", "os-release"), "w", encoding="utf-8") as f:
                f.write('ID=ubuntu\nVERSION_ID="22.04"\n')
            pri_sbom = os.path.join(tmp, "pri.cdx.json")
            with open(pri_sbom, "w", encoding="utf-8") as f:
                json.dump({"bomFormat": "CycloneDX", "specVersion": "1.5", "metadata": {"component": {"type": "operating-system", "name": "ubuntu", "version": "20.04"}}, "components": []}, f)
            pri_trivy = os.path.join(tmp, "pri-trivy.json")
            with open(pri_trivy, "w", encoding="utf-8") as f:
                json.dump({"SchemaVersion": 2, "ArtifactName": "pri", "Metadata": {"OS": {"Family": "ubuntu", "Name": "24.04"}}, "Results": []}, f)
            self.assertEqual(report_gen.detect_ubuntu_release({}, "host-collected", pri_dir, pri_sbom, pri_trivy), {"is_ubuntu": True, "release": "22.04", "source": "os-release"})
            self.assertEqual(report_gen.detect_ubuntu_release({}, "container-tar", "", pri_sbom, pri_trivy), {"is_ubuntu": True, "release": "20.04", "source": "sbom"})
            self.assertEqual(report_gen.detect_ubuntu_release({}, "container-tar", "", "", pri_trivy), {"is_ubuntu": True, "release": "24.04", "source": "trivy"})

            # Verify fFixStatus filtering in JS via Node
            script_src = _extract_script_block(html_text)
            start_idx = script_src.find("const FIX_STATUS_TEXT =")
            end_idx = script_src.find("// Tab 5: Per-host diff")
            self.assertGreater(start_idx, 0)
            self.assertGreater(end_idx, start_idx)
            js_filter_test = f"""
const DATA = {json.dumps(data, ensure_ascii=False)};
const esc = s => String(s ?? '').replace(/[&<>\"']/g, c => ({{'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',\"'\":'&#39;'}}[c]));
const _els = {{}};
const _mkEl = (init={{}}) => Object.assign({{ textContent: '', innerHTML: '', value: '', checked: false, style: {{}}, disabled: false, classList: {{ add(){{}}, remove(){{}}, toggle(){{}} }}, addEventListener(){{}}, appendChild(){{}}, querySelectorAll(){{ return []; }}, dataset: {{}} }}, init);
_els['fFixStatus'] = _mkEl({{ value: 'active' }});
_els['fEng'] = _mkEl({{ value: '0' }});
const document = {{ getElementById: (id) => (_els[id] || (_els[id] = _mkEl())), querySelectorAll: () => [], createElement: () => _mkEl() }};
const window = {{ location: {{ protocol: 'http:' }} }};
{script_src[start_idx:end_idx]}
const activeCount = filtered.length;
_els['fFixStatus'].value = 'not_affected';
renderTable();
const naCount = filtered.length;
_els['fFixStatus'].value = 'all';
renderTable();
const allCount = filtered.length;
console.log(JSON.stringify({{ activeCount, naCount, allCount, tbody: _els['tbody'].innerHTML }}));
"""
            js_f_path = os.path.join(tmp, "test_filter.js")
            with open(js_f_path, "w", encoding="utf-8") as f:
                f.write(js_filter_test)
            fproc = subprocess.run([node_bin, js_f_path], capture_output=True, text=True, check=True)
            fres = json.loads(fproc.stdout)
            self.assertEqual(fres["activeCount"], 1)
            self.assertEqual(fres["naCount"], 1)
            self.assertEqual(fres["allCount"], 2)
            self.assertIn("官方判定已修補", fres["tbody"])

    def test_acceptance_8_missing_index_marks_unknown_never_zanwu(self):
        with tempfile.TemporaryDirectory() as tmp:
            rep_dir = os.path.join(tmp, "20261224-100008")
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            missing_db = os.path.join(tmp, "does_not_exist.sqlite")
            _write_host(
                rep_dir,
                "u20",
                runtime={"os_pretty": "Ubuntu 20.04.6 LTS", "kernel_running": "5.4.0-1133-kvm"},
                trivy_metadata={"OS": {"Family": "ubuntu", "Name": "20.04"}},
                trivy_vulns=[{
                    "VulnerabilityID": "CVE-2025-48384",
                    "PkgName": "git",
                    "InstalledVersion": "1:2.25.1-1ubuntu3.13",
                    "FixedVersion": "1:2.25.1-1ubuntu3.14",
                    "Severity": "HIGH",
                }],
            )

            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-24", ubuntu_db=missing_db)
            with open(os.path.join(rep_dir, "summary.json"), encoding="utf-8") as f:
                summary = json.load(f)
            with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                html_text = f.read()
            data = _extract_embedded_data(html_text)

            self.assertEqual(summary["db_metadata"]["ubuntu"]["status"], "missing")
            self.assertEqual(summary["kpis"]["fix_unknown"], 1)
            self.assertEqual(summary["kpis"]["fix_available"], 0)
            row = data["rows"][0]
            self.assertEqual(row["fix_status"], "unknown")
            self.assertEqual(row["fix_source"], "ubuntu_db_missing")
            self.assertFalse(row["fixed"])
            self.assertIn("未確認", html_text)
            self.assertNotIn("暫無修補", html_text)

    def test_acceptance_16_container_image_uses_official_osv_and_never_os_pretty(self):
        with tempfile.TemporaryDirectory() as tmp:
            tar_path = os.path.join(tmp, "osv.tar.xz")
            db_path = os.path.join(tmp, "status.sqlite")
            _build_osv_tar(
                tar_path,
                {
                    "osv/cve/2025/UBUNTU-CVE-2025-48384.json": {
                        "id": "UBUNTU-CVE-2025-48384",
                        "upstream": ["CVE-2025-48384"],
                        "modified": "2026-12-23T00:00:00Z",
                        "severity": [{"type": "Ubuntu", "score": "high"}],
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:Pro:20.04:LTS", "name": "git"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:2.25.1-1ubuntu3.14+esm1"}]}],
                            "ecosystem_specific": {"availability": "Available with Ubuntu Pro (Infra-only): https://ubuntu.com/pro"},
                        }],
                    }
                },
                compression="xz",
            )
            ubuntu_status.update(db_path=db_path, from_tar=tar_path)

            rep_dir = os.path.join(tmp, "20261224-100016")
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            # Container 1: os_pretty is "容器映像 (.tar)"; OS version comes from SBOM operating-system
            _write_host(
                rep_dir,
                "u20-ctr",
                kind="container-tar",
                runtime={"os_pretty": "容器映像 (.tar)", "kernel_running": "共用宿主機核心"},
                sbom_metadata_comp={"type": "operating-system", "name": "ubuntu", "version": "20.04"},
                grype_matches=[{
                    "vulnerability": {"id": "CVE-2025-48384", "severity": "High", "fix": {"state": "wont-fix", "versions": []}},
                    "artifact": {"name": "git", "version": "1:2.25.1-1ubuntu3.13", "type": "deb", "purl": "pkg:deb/ubuntu/git@1:2.25.1-1ubuntu3.13"},
                }],
            )
            # Container 2: os_pretty forged to "Ubuntu 20.04.6 LTS" without SBOM OS or Trivy Metadata.OS -> MUST NOT use os_pretty -> unknown
            _write_host(
                rep_dir,
                "ctr-no-meta",
                kind="container-tar",
                runtime={"os_pretty": "Ubuntu 20.04.6 LTS", "kernel_running": "共用宿主機核心"},
                grype_matches=[{
                    "vulnerability": {"id": "CVE-2025-48384", "severity": "High", "fix": {"state": "wont-fix", "versions": []}},
                    "artifact": {"name": "git", "version": "1:2.25.1-1ubuntu3.13", "type": "deb", "purl": "pkg:deb/ubuntu/git@1:2.25.1-1ubuntu3.13"},
                }],
            )

            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-24", ubuntu_db=db_path)
            with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                data = _extract_embedded_data(f.read())
            by_t = {r["target"]: r for r in data["rows"]}

            self.assertEqual(by_t["u20-ctr"]["fix_status"], "pro")
            self.assertTrue(by_t["u20-ctr"]["fixed"])
            self.assertEqual(by_t["u20-ctr"]["fixed_version"], "1:2.25.1-1ubuntu3.14+esm1")

            self.assertEqual(by_t["ctr-no-meta"]["fix_status"], "unknown")
            self.assertEqual(by_t["ctr-no-meta"]["fix_source"], "ubuntu_version_unknown")
            self.assertFalse(by_t["ctr-no-meta"]["fixed"])

    def test_non_ubuntu_and_language_packages_follow_engine(self):
        with tempfile.TemporaryDirectory() as tmp:
            rep_dir = os.path.join(tmp, "20261224-100020")
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            _write_host(
                rep_dir,
                "rocky9",
                runtime={"os_pretty": "Rocky Linux 9.4 (Blue Onyx)", "os_id": "rocky", "os_version_id": "9.4"},
                trivy_metadata={"OS": {"Family": "rocky", "Name": "9.4"}},
                trivy_results=[],
                grype_matches=[
                    {
                        "vulnerability": {"id": "CVE-2026-4001", "severity": "High", "fix": {"state": "fixed", "versions": ["5.2.19"]}},
                        "artifact": {"name": "django", "version": "4.2.30", "type": "python", "purl": "pkg:pypi/django@4.2.30"},
                    },
                    {
                        "vulnerability": {"id": "CVE-2026-4002", "severity": "Medium", "fix": {"state": "wont-fix", "versions": []}},
                        "artifact": {"name": "openssl", "version": "3.0.7", "type": "rpm", "purl": "pkg:rpm/rocky/openssl@3.0.7"},
                    },
                    {
                        "vulnerability": {"id": "CVE-2026-4003", "severity": "Low", "fix": {"state": "unknown", "versions": []}},
                        "artifact": {"name": "zlib", "version": "1.2.11", "type": "rpm", "purl": "pkg:rpm/rocky/zlib@1.2.11"},
                    },
                ],
            )
            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-24")
            with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                html_text = f.read()
            data = _extract_embedded_data(html_text)
            by_cve = {r["id"]: r for r in data["rows"]}

            self.assertEqual(by_cve["CVE-2026-4001"]["fix_status"], "available")
            self.assertEqual(by_cve["CVE-2026-4001"]["fix_source"], "engine")
            self.assertEqual(by_cve["CVE-2026-4002"]["fix_status"], "none")
            self.assertEqual(by_cve["CVE-2026-4002"]["fix_source"], "engine")
            self.assertEqual(by_cve["CVE-2026-4003"]["fix_status"], "unknown")
            self.assertEqual(by_cve["CVE-2026-4003"]["fix_source"], "engine")
            self.assertIn("依引擎回報", html_text)

    def test_p14_dynamic_ubuntu_eol_and_ignores_stale_runtime_eol(self):
        with tempfile.TemporaryDirectory() as tmp:
            rep_dir = os.path.join(tmp, "20261224-100030")
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            cases = [
                # (name, os_pretty, version_id, old_runtime_eol, exp_eol, exp_status, exp_note_sub)
                ("u16", "Ubuntu 16.04.7 LTS", "16.04", False, True, "legacy", "Legacy Support"),
                ("u18", "Ubuntu 18.04.6 LTS", "18.04", False, True, "esm", "ESM"),
                ("u20", "Ubuntu 20.04.6 LTS", "20.04", False, True, "esm", "ESM"),
                ("u24", "Ubuntu 24.04.1 LTS", "24.04", True, False, "standard", "標準支援期內"),
                ("u-unk", "Ubuntu 99.99", "99.99", True, False, "unknown", "未確認"),
            ]
            for name, pretty, ver_id, old_eol, _exp_eol, _exp_st, _sub in cases:
                rootfs = os.path.join(tmp, "collected", name)
                os.makedirs(os.path.join(rootfs, "etc"), exist_ok=True)
                with open(os.path.join(rootfs, "etc", "os-release"), "w", encoding="utf-8") as f:
                    f.write(f'ID=ubuntu\nVERSION_ID="{ver_id}"\n')
                _write_host(
                    rep_dir,
                    name,
                    src=rootfs,
                    runtime={"os_pretty": pretty, "eol": old_eol, "eol_note": "stale note"},
                )

            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-24")
            with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                data = _extract_embedded_data(f.read())
            cards = {c["name"]: c for c in data["target_cards"]}

            for name, _pretty, ver_id, _old_eol, exp_eol, exp_st, exp_note_sub in cases:
                c = cards[name]
                self.assertEqual(c["eol"], exp_eol, msg=f"{name} ({ver_id})")
                self.assertEqual(c["ubuntu_support_status"], exp_st, msg=f"{name} ({ver_id})")
                self.assertIn(exp_note_sub, c["eol_note"], msg=f"{name} ({ver_id})")

            # Verify scanpack.sh has no hardcoded "20.04" EOL checks
            with open(SCANPACK_SH, encoding="utf-8") as f:
                sh_src = f.read()
            self.assertNotIn('"20.04" in os_pretty', sh_src)

    def test_collect_db_metadata_ubuntu_freshness_ok_stale_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = os.path.join(tmp, "cache")
            os.makedirs(os.path.join(cache_dir, "ubuntu"), exist_ok=True)
            db_path = os.path.join(cache_dir, "ubuntu", "status.sqlite")

            # Missing
            meta_missing = report_gen.collect_db_metadata(cache_dir=cache_dir, root_dir=tmp, today_str="2026-12-24")
            self.assertEqual(meta_missing["ubuntu"]["status"], "missing")
            self.assertFalse(meta_missing["ubuntu"]["present"])

            # Fresh (1 day old -> ok)
            tar_fresh = os.path.join(tmp, "fresh.tar.xz")
            _build_osv_tar(
                tar_fresh,
                {
                    "osv/cve/2026/UBUNTU-CVE-2026-5001.json": {
                        "id": "UBUNTU-CVE-2026-5001",
                        "modified": "2026-12-23T00:00:00Z",
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "curl"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "8.5.0-1"}]}],
                        }],
                    }
                },
                compression="xz",
            )
            ubuntu_status.update(db_path=db_path, from_tar=tar_fresh)
            meta_ok = report_gen.collect_db_metadata(cache_dir=cache_dir, root_dir=tmp, today_str="2026-12-24")
            self.assertEqual(meta_ok["ubuntu"]["status"], "ok")
            self.assertEqual(meta_ok["ubuntu"]["age_days"], 1)

            # Stale (>7 days old -> stale)
            tar_stale = os.path.join(tmp, "stale.tar.xz")
            _build_osv_tar(
                tar_stale,
                {
                    "osv/cve/2026/UBUNTU-CVE-2026-5002.json": {
                        "id": "UBUNTU-CVE-2026-5002",
                        "modified": "2026-12-01T00:00:00Z",
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "curl"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "8.5.0-1"}]}],
                        }],
                    }
                },
                compression="xz",
            )
            ubuntu_status.update(db_path=db_path, from_tar=tar_stale)
            meta_stale = report_gen.collect_db_metadata(cache_dir=cache_dir, root_dir=tmp, today_str="2026-12-24")
            self.assertEqual(meta_stale["ubuntu"]["status"], "stale")
            self.assertEqual(meta_stale["ubuntu"]["age_days"], 23)


def _run_report_js_probe(tmp_dir: str, html_text: str, probe_js: str) -> dict:
    node_bin = shutil.which("node")
    if not node_bin:
        raise unittest.SkipTest("node binary not available")
    script_src = _extract_script_block(html_text)
    harness = f"""
const _els = {{}};
const _mkEl = (init={{}}) => Object.assign({{
  textContent: '',
  innerHTML: '',
  value: '',
  checked: false,
  style: {{}},
  disabled: false,
  classList: {{ add(){{}}, remove(){{}}, toggle(){{}} }},
  addEventListener(){{}},
  appendChild(){{}},
  querySelectorAll(){{ return []; }},
  dataset: {{}},
}}, init);
_els['fFixStatus'] = _mkEl({{ value: 'active' }});
_els['fEng'] = _mkEl({{ value: '0' }});
_els['hLevel'] = _mkEl({{ value: '' }});
const document = {{
  getElementById: (id) => (_els[id] || (_els[id] = _mkEl())),
  querySelectorAll: () => [],
  createElement: () => _mkEl(),
}};
const window = {{ location: {{ protocol: 'http:' }} }};
{script_src}
{probe_js}
"""
    js_path = os.path.join(tmp_dir, "probe.js")
    with open(js_path, "w", encoding="utf-8") as f:
        f.write(harness)
    proc = subprocess.run([node_bin, js_path], capture_output=True, text=True, check=True)
    return json.loads(proc.stdout)


class TestBatch3ReviewFixes(unittest.TestCase):
    """Tests for the 6 Batch 3 acceptance review fixes."""

    def test_balanced_embed_over_3000_preserves_all_fix_status_and_truncation_notice(self):
        with tempfile.TemporaryDirectory() as tmp:
            tar_path = os.path.join(tmp, "osv.tar.xz")
            db_path = os.path.join(tmp, "status.sqlite")
            osv_files = {}
            trivy_vulns = []
            grype_matches = []
            dpkg_lines = []

            # Build 3,500 findings covering all 5 fix_status values:
            # available (1500), pro (600), none (500), unknown (500), not_affected (400)
            specs = [
                ("available", 1500),
                ("pro", 600),
                ("none", 500),
                ("unknown", 500),
                ("not_affected", 400),
            ]
            idx = 0
            for st, count in specs:
                for _ in range(count):
                    idx += 1
                    cve = f"CVE-2026-{idx:05d}"
                    pkg = f"pkg-{st}-{idx:04d}"
                    inst_ver = "1.0-2" if st == "not_affected" else "1.0-1"
                    dpkg_lines.append(f"Package: {pkg}\nStatus: install ok installed\nVersion: {inst_ver}\n")
                    trivy_vulns.append({
                        "VulnerabilityID": cve,
                        "PkgName": pkg,
                        "InstalledVersion": inst_ver,
                        "FixedVersion": "",
                        "Severity": "HIGH" if st in ("available", "pro") else "MEDIUM",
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
                    elif st == "not_affected":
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
                    # st == "unknown" intentionally omitted from OSV index

            _build_osv_tar(tar_path, osv_files, compression="xz")
            ubuntu_status.update(db_path=db_path, from_tar=tar_path)

            rep_dir = os.path.join(tmp, "20261224-110001")
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            rootfs = os.path.join(tmp, "collected", "u24-big")
            os.makedirs(os.path.join(rootfs, "etc"), exist_ok=True)
            os.makedirs(os.path.join(rootfs, "var", "lib", "dpkg"), exist_ok=True)
            with open(os.path.join(rootfs, "etc", "os-release"), "w", encoding="utf-8") as f:
                f.write('ID=ubuntu\nVERSION_ID="24.04"\n')
            with open(os.path.join(rootfs, "var", "lib", "dpkg", "status"), "w", encoding="utf-8") as f:
                f.write("\n".join(dpkg_lines))

            _write_host(
                rep_dir,
                "u24-big",
                src=rootfs,
                runtime={"os_pretty": "Ubuntu 24.04.1 LTS", "kernel_running": "6.8.0-45-generic"},
                trivy_vulns=trivy_vulns,
                grype_matches=grype_matches,
            )
            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-24", ubuntu_db=db_path)

            with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                html_text = f.read()
            data = _extract_embedded_data(html_text)
            self.assertEqual(data["rows_total"], 3500)
            self.assertEqual(len(data["rows"]), 3000)

            by_st = data["embed_stats"]["by_status"]
            for st, expected_total in specs:
                self.assertEqual(by_st[st]["total"], expected_total)
                self.assertGreaterEqual(by_st[st]["embedded"], 100, msg=f"{st} must reserve >=100 rows in embed")

            # Verify JS filtering in Node for active, all, and each of the 5 fix_status values
            probe = """
const modes = ['active', 'all', 'available', 'pro', 'none', 'unknown', 'not_affected'];
const results = {};
for (const m of modes) {
  _els['fFixStatus'].value = m;
  renderTable();
  results[m] = {
    count: filtered.length,
    rowCountText: _els['rowCount'].textContent,
    truncText: _els['embedTruncNotice'].textContent,
  };
}
console.log(JSON.stringify(results));
"""
            res = _run_report_js_probe(tmp, html_text, probe)
            for st, expected_total in specs:
                self.assertGreaterEqual(res[st]["count"], 100)
                emb_cnt = by_st[st]["embedded"]
                if emb_cnt < expected_total:
                    expected_msg = f"顯示 {emb_cnt}／共 {expected_total} 筆，完整內容請看 CSV"
                    self.assertIn(expected_msg, res[st]["rowCountText"])
                    self.assertIn(expected_msg, res[st]["truncText"])

            # Check 'all' and 'active' truncation notices too
            self.assertIn("顯示 3000／共 3500 筆，完整內容請看 CSV", res["all"]["rowCountText"])
            self.assertIn("顯示 3000／共 3500 筆，完整內容請看 CSV", res["all"]["truncText"])
            act_emb = data["embed_stats"]["active_embedded"]
            act_tot = data["embed_stats"]["active_total"]
            self.assertLess(act_emb, act_tot)
            self.assertIn(f"顯示 {act_emb}／共 {act_tot} 筆，完整內容請看 CSV", res["active"]["rowCountText"])

    def test_canonical_data_date_and_stale_missing_banners_in_html(self):
        with tempfile.TemporaryDirectory() as tmp:
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            def _gen_and_probe(name: str, db_arg: str, mod_date: str):
                db_p = db_arg
                if mod_date:
                    tar_p = os.path.join(tmp, f"{name}.tar.xz")
                    _build_osv_tar(
                        tar_p,
                        {
                            "osv/cve/2026/UBUNTU-CVE-2026-6001.json": {
                                "id": "UBUNTU-CVE-2026-6001",
                                "upstream": ["CVE-2026-6001"],
                                "modified": f"{mod_date}T00:00:00Z",
                                "affected": [{
                                    "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "curl"},
                                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "8.5.0-2"}]}],
                                }],
                            }
                        },
                        compression="xz",
                    )
                    ubuntu_status.update(db_path=db_p, from_tar=tar_p)
                rep_d = os.path.join(tmp, f"rep-{name}")
                _write_host(
                    rep_d,
                    "u24",
                    runtime={"os_pretty": "Ubuntu 24.04.1 LTS"},
                    trivy_metadata={"OS": {"Family": "ubuntu", "Name": "24.04"}},
                    trivy_vulns=[{
                        "VulnerabilityID": "CVE-2026-6001",
                        "PkgName": "curl",
                        "InstalledVersion": "8.5.0-1",
                        "Severity": "MEDIUM",
                    }],
                )
                report_gen.cmd_report(rep_d, exc_path, today_str="2026-12-24", ubuntu_db=db_p)
                with open(os.path.join(rep_d, "report.html"), encoding="utf-8") as f:
                    html_txt = f.read()
                probe = """
console.log(JSON.stringify({
  head: _els['canonicalMetaHead'].textContent,
  banner: _els['canonicalBanner'].innerHTML,
}));
"""
                return _run_report_js_probe(tmp, html_txt, probe)

            # Fresh DB (2026-12-23, age 1 day)
            res_ok = _gen_and_probe("ok", os.path.join(tmp, "ok.sqlite"), "2026-12-23")
            self.assertIn("Canonical 官方資料：2026-12-23", res_ok["head"])
            self.assertEqual(res_ok["banner"], "")

            # Stale DB (2026-12-10, age 14 days > 7)
            res_stale = _gen_and_probe("stale", os.path.join(tmp, "stale.sqlite"), "2026-12-10")
            self.assertIn("Canonical 官方資料：2026-12-10", res_stale["head"])
            self.assertIn("已過期", res_stale["banner"])
            self.assertIn("2026-12-10", res_stale["banner"])

            # Missing DB
            res_miss = _gen_and_probe("missing", os.path.join(tmp, "missing.sqlite"), "")
            self.assertIn("缺少索引", res_miss["head"])
            self.assertIn("缺少 Canonical 官方漏洞索引", res_miss["banner"])

    def test_mid_query_sqlite_database_error_downgrades_all_ubuntu_deb_and_zeros_not_affected(self):
        with tempfile.TemporaryDirectory() as tmp:
            tar_path = os.path.join(tmp, "osv.tar.xz")
            db_path = os.path.join(tmp, "status.sqlite")
            _build_osv_tar(
                tar_path,
                {
                    "osv/cve/2026/UBUNTU-CVE-2026-7001.json": {
                        "id": "UBUNTU-CVE-2026-7001",
                        "upstream": ["CVE-2026-7001"],
                        "modified": "2026-12-23T00:00:00Z",
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:20.04:LTS", "name": "curl"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "7.68.0-1ubuntu2.20"}]}],
                            "ecosystem_specific": {"availability": "No subscription required"},
                        }],
                    },
                    "osv/cve/2026/UBUNTU-CVE-2026-7002.json": {
                        "id": "UBUNTU-CVE-2026-7002",
                        "upstream": ["CVE-2026-7002"],
                        "modified": "2026-12-23T00:00:00Z",
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:Pro:20.04:LTS", "name": "git"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:2.25.1-1ubuntu3.14+esm1"}]}],
                            "ecosystem_specific": {"availability": "Available with Ubuntu Pro"},
                        }],
                    },
                },
                compression="xz",
            )
            ubuntu_status.update(db_path=db_path, from_tar=tar_path)

            rep_dir = os.path.join(tmp, "20261224-110003")
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            rootfs = os.path.join(tmp, "collected", "u20")
            os.makedirs(os.path.join(rootfs, "etc"), exist_ok=True)
            os.makedirs(os.path.join(rootfs, "var", "lib", "dpkg"), exist_ok=True)
            with open(os.path.join(rootfs, "etc", "os-release"), "w", encoding="utf-8") as f:
                f.write('ID=ubuntu\nVERSION_ID="20.04"\n')
            with open(os.path.join(rootfs, "var", "lib", "dpkg", "status"), "w", encoding="utf-8") as f:
                f.write(
                    "Package: curl\nStatus: install ok installed\nVersion: 7.68.0-1ubuntu2.25\n\n"
                    "Package: git\nStatus: install ok installed\nVersion: 1:2.25.1-1ubuntu3.13\n"
                )

            _write_host(
                rep_dir,
                "u20",
                src=rootfs,
                runtime={"os_pretty": "Ubuntu 20.04.6 LTS", "kernel_running": "5.4.0-1133-kvm"},
                trivy_vulns=[
                    {
                        "VulnerabilityID": "CVE-2026-7001",
                        "PkgName": "curl",
                        "InstalledVersion": "7.68.0-1ubuntu2.25",
                        "Severity": "HIGH",
                    },
                    {
                        "VulnerabilityID": "CVE-2026-7002",
                        "PkgName": "git",
                        "InstalledVersion": "1:2.25.1-1ubuntu3.13",
                        "Severity": "HIGH",
                    },
                ],
                grype_matches=[
                    {
                        "vulnerability": {"id": "CVE-2026-7099", "severity": "Medium", "fix": {"state": "fixed", "versions": ["5.2.0"]}},
                        "artifact": {"name": "django", "version": "4.2.0", "type": "python", "purl": "pkg:pypi/django@4.2.0"},
                    }
                ],
            )

            orig_lookup = ubuntu_status.UbuntuStatusDB.lookup
            call_counter = {"n": 0}

            def flaky_lookup(self_db, release, source, cve):
                call_counter["n"] += 1
                if call_counter["n"] == 1:
                    # 1st lookup succeeds (returns curl not_affected or git pro)
                    return orig_lookup(self_db, release, source, cve)
                raise sqlite3.DatabaseError("database disk image is malformed")

            with mock.patch.object(ubuntu_status.UbuntuStatusDB, "lookup", flaky_lookup):
                report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-24", ubuntu_db=db_path)

            with open(os.path.join(rep_dir, "summary.json"), encoding="utf-8") as f:
                summary = json.load(f)
            with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                html_text = f.read()
            data = _extract_embedded_data(html_text)

            self.assertEqual(summary["db_metadata"]["ubuntu"]["status"], "corrupted")
            self.assertIn("malformed", summary["db_metadata"]["ubuntu"]["error"])
            self.assertEqual(summary["kpis"]["not_affected"], 0)

            deb_rows = [r for r in data["rows"] if r["eco_group"] == "deb"]
            self.assertEqual(len(deb_rows), 2)
            for r in deb_rows:
                self.assertEqual(r["fix_status"], "unknown")
                self.assertEqual(r["fix_source"], "ubuntu_db_corrupted")
                self.assertFalse(r["fixed"])
                self.assertEqual(r["fixed_version"], "")

            # Non-deb language package still follows engine
            py_rows = [r for r in data["rows"] if r["eco_group"] == "pypi"]
            self.assertEqual(len(py_rows), 1)
            self.assertEqual(py_rows[0]["fix_status"], "available")
            self.assertEqual(py_rows[0]["fix_source"], "engine")

            # Verify HTML banner renders corruption alert
            res_js = _run_report_js_probe(
                tmp,
                html_text,
                'console.log(JSON.stringify({ head: _els["canonicalMetaHead"].textContent, banner: _els["canonicalBanner"].innerHTML }));',
            )
            self.assertIn("索引損壞", res_js["head"])
            self.assertIn("Canonical 官方漏洞索引損壞", res_js["banner"])
            self.assertIn("malformed", res_js["banner"])

    def test_ubuntu_releases_json_matches_official_release_cycle_month_end(self):
        rel_path = os.path.join(PACK_DIR, "data", "ubuntu_releases.json")
        with open(rel_path, encoding="utf-8") as f:
            doc = json.load(f)
        self.assertEqual(doc["source_url"], "https://ubuntu.com/about/release-cycle")
        self.assertIn("官方僅公布月份", doc.get("note", ""))

        expected = {
            "14.04": ("2014-04-30", "2019-04-30", "2024-05-31", "2029-05-31"),
            "16.04": ("2016-04-30", "2021-04-30", "2026-05-31", "2031-05-31"),
            "18.04": ("2018-04-30", "2023-05-31", "2028-05-31", "2033-05-31"),
            "20.04": ("2020-04-30", "2025-05-31", "2030-05-31", "2035-05-31"),
            "22.04": ("2022-04-30", "2027-05-31", "2032-05-31", "2037-05-31"),
            "24.04": ("2024-04-30", "2029-05-31", "2034-05-31", "2039-05-31"),
            "26.04": ("2026-04-30", "2031-05-31", "2036-05-31", "2041-05-31"),
            "26.10": ("2026-10-31", "2027-07-31", None, None),
        }
        rels = doc["releases"]
        for ver, (rel_d, std_d, esm_d, leg_d) in expected.items():
            self.assertEqual(rels[ver]["release_date"], rel_d, msg=ver)
            self.assertEqual(rels[ver]["standard_eol"], std_d, msg=ver)
            self.assertEqual(rels[ver]["esm_eol"], esm_d, msg=ver)
            self.assertEqual(rels[ver]["legacy_eol"], leg_d, msg=ver)

    def test_reports_index_list_reports_four_fix_counts_and_web_index_html(self):
        with tempfile.TemporaryDirectory() as tmp:
            reports_root = os.path.join(tmp, "reports")
            new_rep = os.path.join(reports_root, "20261224-120002")
            old_rep = os.path.join(reports_root, "20261220-120001")
            os.makedirs(new_rep, exist_ok=True)
            os.makedirs(old_rep, exist_ok=True)

            with open(os.path.join(new_rep, "summary.json"), "w", encoding="utf-8") as f:
                json.dump({
                    "schema_version": 2,
                    "generated_at": "2026-12-24 12:00:02 CST (+0800)",
                    "targets": ["u24"],
                    "kpis": {
                        "active_findings": 10,
                        "high_fixable": 3,
                        "fixable_total": 5,
                        "fix_available": 2,
                        "fix_pro": 3,
                        "fix_none": 4,
                        "fix_unknown": 1,
                    },
                }, f)
            with open(os.path.join(old_rep, "summary.json"), "w", encoding="utf-8") as f:
                json.dump({
                    "schema_version": 1,
                    "generated_at": "2026-12-20 12:00:01 CST (+0800)",
                    "targets": ["legacy-host"],
                    "kpis": {
                        "active_findings": 8,
                        "high_fixable": 1,
                        "fixable_total": 2,
                    },
                }, f)

            report_gen.update_reports_index(reports_root)
            with open(os.path.join(reports_root, "index.json"), encoding="utf-8") as f:
                idx = json.load(f)
            by_dir = {e["dir"]: e for e in idx}
            self.assertEqual(by_dir["20261224-120002"]["fix_available"], 2)
            self.assertEqual(by_dir["20261224-120002"]["fix_pro"], 3)
            self.assertEqual(by_dir["20261224-120002"]["fix_none"], 4)
            self.assertEqual(by_dir["20261224-120002"]["fix_unknown"], 1)
            self.assertNotIn("fix_available", by_dir["20261220-120001"])

            ctx = web_console.ConsoleContext(root_dir=Path(tmp), bind="127.0.0.1", port=18473, token="")
            listed = {e["dir"]: e for e in ctx.list_reports()}
            self.assertEqual(listed["20261224-120002"]["fix_available"], 2)
            self.assertEqual(listed["20261224-120002"]["fix_pro"], 3)
            self.assertEqual(listed["20261224-120002"]["fix_none"], 4)
            self.assertEqual(listed["20261224-120002"]["fix_unknown"], 1)
            self.assertNotIn("fix_available", listed["20261220-120001"])

            with open(os.path.join(PACK_DIR, "web", "index.html"), encoding="utf-8") as f:
                console_html = f.read()
            self.assertNotIn("多數暫無官方修補", console_html)
            self.assertIn("一般更新可修", console_html)
            self.assertIn("需 Ubuntu Pro", console_html)
            self.assertIn("目前沒有修補", console_html)
            self.assertIn("未確認", console_html)

    def test_6a_index_present_but_no_record_returns_unknown_not_none(self):
        with tempfile.TemporaryDirectory() as tmp:
            tar_path = os.path.join(tmp, "osv.tar.xz")
            db_path = os.path.join(tmp, "status.sqlite")
            _build_osv_tar(
                tar_path,
                {
                    "osv/cve/2026/UBUNTU-CVE-2026-8001.json": {
                        "id": "UBUNTU-CVE-2026-8001",
                        "upstream": ["CVE-2026-8001"],
                        "modified": "2026-12-23T00:00:00Z",
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "curl"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "8.5.0-2"}]}],
                        }],
                    }
                },
                compression="xz",
            )
            ubuntu_status.update(db_path=db_path, from_tar=tar_path)

            with ubuntu_status.UbuntuStatusDB(db_path=db_path) as db:
                res = report_gen.resolve_fix_status(
                    {
                        "id": "CVE-2026-9999",
                        "eco_group": "deb",
                        "source_package": "openssl",
                        "packages": [{"name": "openssl", "version": "3.0.13-0ubuntu3", "source_version": "3.0.13-0ubuntu3", "is_meta": False}],
                        "engine_fix_details": {"grype": {"state": "wont-fix", "fixed_version": ""}},
                    },
                    is_ubuntu_target=True,
                    ubuntu_release="24.04",
                    ubuntu_db=db,
                )
            self.assertEqual(res["fix_status"], "unknown")
            self.assertEqual(res["fix_source"], "canonical_osv")
            self.assertFalse(res["fixed"])

    def test_6b_standard_installed_but_pro_has_higher_fix_returns_pro_not_not_affected(self):
        with tempfile.TemporaryDirectory() as tmp:
            tar_path = os.path.join(tmp, "osv.tar.xz")
            db_path = os.path.join(tmp, "status.sqlite")
            _build_osv_tar(
                tar_path,
                {
                    "osv/cve/2026/UBUNTU-CVE-2026-8002.json": {
                        "id": "UBUNTU-CVE-2026-8002",
                        "upstream": ["CVE-2026-8002"],
                        "modified": "2026-12-23T00:00:00Z",
                        "affected": [
                            {
                                "package": {"ecosystem": "Ubuntu:20.04:LTS", "name": "openssl"},
                                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.1.1f-1ubuntu2.20"}]}],
                                "ecosystem_specific": {"availability": "No subscription required"},
                            },
                            {
                                "package": {"ecosystem": "Ubuntu:Pro:20.04:LTS", "name": "openssl"},
                                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.1.1f-1ubuntu2.22+esm1"}]}],
                                "ecosystem_specific": {"availability": "Available with Ubuntu Pro"},
                            },
                        ],
                    }
                },
                compression="xz",
            )
            ubuntu_status.update(db_path=db_path, from_tar=tar_path)

            with ubuntu_status.UbuntuStatusDB(db_path=db_path) as db:
                res = report_gen.resolve_fix_status(
                    {
                        "id": "CVE-2026-8002",
                        "eco_group": "deb",
                        "source_package": "openssl",
                        "packages": [{"name": "openssl", "version": "1.1.1f-1ubuntu2.21", "source_version": "1.1.1f-1ubuntu2.21", "is_meta": False}],
                        "engine_fix_details": {},
                    },
                    is_ubuntu_target=True,
                    ubuntu_release="20.04",
                    ubuntu_db=db,
                )
            self.assertEqual(res["fix_status"], "pro")
            self.assertTrue(res["fixed"])
            self.assertEqual(res["fixed_version"], "1.1.1f-1ubuntu2.22+esm1")

    def test_6c_source_version_differs_from_binary_version_uses_source_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            tar_path = os.path.join(tmp, "osv.tar.xz")
            db_path = os.path.join(tmp, "status.sqlite")
            _build_osv_tar(
                tar_path,
                {
                    "osv/cve/2026/UBUNTU-CVE-2026-8003.json": {
                        "id": "UBUNTU-CVE-2026-8003",
                        "upstream": ["CVE-2026-8003"],
                        "modified": "2026-12-23T00:00:00Z",
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "foo"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.2-4"}]}],
                            "ecosystem_specific": {"availability": "No subscription required"},
                        }],
                    },
                    "osv/cve/2026/UBUNTU-CVE-2026-8004.json": {
                        "id": "UBUNTU-CVE-2026-8004",
                        "upstream": ["CVE-2026-8004"],
                        "modified": "2026-12-23T00:00:00Z",
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "bar"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.2-2"}]}],
                            "ecosystem_specific": {"availability": "No subscription required"},
                        }],
                    },
                },
                compression="xz",
            )
            ubuntu_status.update(db_path=db_path, from_tar=tar_path)

            rep_dir = os.path.join(tmp, "20261224-110006")
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            rootfs = os.path.join(tmp, "collected", "u24")
            os.makedirs(os.path.join(rootfs, "etc"), exist_ok=True)
            os.makedirs(os.path.join(rootfs, "var", "lib", "dpkg"), exist_ok=True)
            with open(os.path.join(rootfs, "etc", "os-release"), "w", encoding="utf-8") as f:
                f.write('ID=ubuntu\nVERSION_ID="24.04"\n')
            with open(os.path.join(rootfs, "var", "lib", "dpkg", "status"), "w", encoding="utf-8") as f:
                f.write(
                    # Case A: binary has epoch 2:0.9-1 (> 1.2-4!), but Source version is 1.2-3 (< 1.2-4) -> must be available!
                    "Package: foo-bin\n"
                    "Status: install ok installed\n"
                    "Version: 2:0.9-1\n"
                    "Source: foo (1.2-3)\n\n"
                    # Case B: binary version is 0.9-1 (< 1.2-2!), but Source version is 1.2-3 (>= 1.2-2) -> must be not_affected!
                    "Package: bar-bin\n"
                    "Status: install ok installed\n"
                    "Version: 0.9-1\n"
                    "Source: bar (1.2-3)\n"
                )

            _write_host(
                rep_dir,
                "u24",
                src=rootfs,
                runtime={"os_pretty": "Ubuntu 24.04.1 LTS"},
                trivy_vulns=[
                    {"VulnerabilityID": "CVE-2026-8003", "PkgName": "foo-bin", "InstalledVersion": "2:0.9-1", "Severity": "HIGH"},
                    {"VulnerabilityID": "CVE-2026-8004", "PkgName": "bar-bin", "InstalledVersion": "0.9-1", "Severity": "HIGH"},
                ],
            )
            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-24", ubuntu_db=db_path)
            with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                data = _extract_embedded_data(f.read())
            by_cve = {r["id"]: r for r in data["rows"]}

            self.assertEqual(by_cve["CVE-2026-8003"]["source_version"], "1.2-3")
            self.assertEqual(by_cve["CVE-2026-8003"]["fix_status"], "available")
            self.assertTrue(by_cve["CVE-2026-8003"]["fixed"])

            self.assertEqual(by_cve["CVE-2026-8004"]["source_version"], "1.2-3")
            self.assertEqual(by_cve["CVE-2026-8004"]["fix_status"], "not_affected")
            self.assertFalse(by_cve["CVE-2026-8004"]["fixed"])

    def test_6d_dpkg_ver_cmp_vs_ver_cmp_differences(self):
        # 1. Explicit cases where dpkg_ver_cmp and ver_cmp disagree (~ / -rc / epoch 1: / v-prefix)
        self.assertEqual(report_gen.ver_cmp("1.0-rc1", "1.0"), -1)
        self.assertEqual(report_gen.dpkg_ver_cmp("1.0-rc1", "1.0"), 1)

        self.assertEqual(report_gen.ver_cmp("1.0-rc1", "1.0~rc1"), 0)
        self.assertEqual(report_gen.dpkg_ver_cmp("1.0-rc1", "1.0~rc1"), 1)

        self.assertEqual(report_gen.ver_cmp("1:1.0-rc1", "1:1.0"), -1)
        self.assertEqual(report_gen.dpkg_ver_cmp("1:1.0-rc1", "1:1.0"), 1)

        self.assertEqual(report_gen.ver_cmp("1:1.0-beta1", "1:1.0~beta1"), 0)
        self.assertEqual(report_gen.dpkg_ver_cmp("1:1.0-beta1", "1:1.0~beta1"), 1)

        self.assertEqual(report_gen.ver_cmp("v1.0-1", "1.0-1"), 0)
        self.assertEqual(report_gen.dpkg_ver_cmp("v1.0-1", "1.0-1"), 1)

        # 2. Tilde (~) and epoch (1:) strict Debian Policy §5.6.12 ordering
        self.assertEqual(report_gen.dpkg_ver_cmp("1.0~", "1.0"), -1)
        self.assertEqual(report_gen.dpkg_ver_cmp("1:1.0~ubuntu1", "1:1.0"), -1)
        self.assertEqual(report_gen.dpkg_ver_cmp("1:0.9-1", "2.0-1"), 1)

        # 3. Dotted meta kernel version trap (5.4.0.1133.129 vs 5.4.0-1139.148)
        self.assertEqual(report_gen.dpkg_ver_cmp("5.4.0.1133.129", "5.4.0-1139.148"), 1)
        self.assertEqual(report_gen.ver_cmp("5.4.0.1133.129", "5.4.0-1139.148"), 1)

    def test_update_mixed_valid_and_corrupt_json_fails_and_preserves_old_db(self):
        with tempfile.TemporaryDirectory() as tmp:
            good_tar = os.path.join(tmp, "good.tar.xz")
            mixed_bad_tar = os.path.join(tmp, "mixed_bad.tar.xz")
            db_path = os.path.join(tmp, "status.sqlite")

            _build_osv_tar(
                good_tar,
                {
                    "osv/cve/2026/UBUNTU-CVE-2026-2000.json": {
                        "id": "UBUNTU-CVE-2026-2000",
                        "upstream": ["CVE-2026-2000"],
                        "modified": "2026-12-23T00:00:00Z",
                        "severity": [{"type": "Ubuntu", "score": "medium"}],
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "curl"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "8.5.0-2ubuntu10.2"}]}],
                            "ecosystem_specific": {"availability": "No subscription required"},
                        }],
                    }
                },
                compression="xz",
            )
            ubuntu_status.update(db_path=db_path, from_tar=good_tar)

            # Archive with valid JSON records AND one corrupt JSON file
            _build_osv_tar(
                mixed_bad_tar,
                {
                    "osv/cve/2026/UBUNTU-CVE-2026-3000.json": {
                        "id": "UBUNTU-CVE-2026-3000",
                        "upstream": ["CVE-2026-3000"],
                        "modified": "2026-12-24T00:00:00Z",
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "openssl"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.13-0ubuntu3.5"}]}],
                        }],
                    },
                    "osv/cve/2026/UBUNTU-CVE-2026-9998.json": b'{"id": "UBUNTU-CVE-2026-9998", "broken": ',
                    "osv/cve/2026/UBUNTU-CVE-2026-3001.json": {
                        "id": "UBUNTU-CVE-2026-3001",
                        "upstream": ["CVE-2026-3001"],
                        "modified": "2026-12-24T00:00:00Z",
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "git"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:2.43.0-1ubuntu7.2"}]}],
                        }],
                    },
                },
                compression="xz",
            )

            with self.assertRaises(json.JSONDecodeError):
                ubuntu_status.update(db_path=db_path, from_tar=mixed_bad_tar)

            # CLI update must also fail with non-zero exit code
            cli_proc = subprocess.run(
                [sys.executable, os.path.join(PACK_DIR, "ubuntu_status.py"), "update", "--db", db_path, "--from-tar", mixed_bad_tar],
                capture_output=True, text=True,
            )
            self.assertNotEqual(cli_proc.returncode, 0)

            # No leftover temporary files
            leftovers = [fn for fn in os.listdir(tmp) if fn.startswith(".tmp_")]
            self.assertEqual(leftovers, [])

            # Old index remains intact and new records from failed archive were not committed
            with ubuntu_status.UbuntuStatusDB(db_path=db_path) as db:
                self.assertTrue(db.is_available())
                old_recs = db.lookup("24.04", "curl", "CVE-2026-2000")
                self.assertEqual(len(old_recs), 1)
                self.assertEqual(old_recs[0]["fixed"], "8.5.0-2ubuntu10.2")
                self.assertEqual(db.lookup("24.04", "openssl", "CVE-2026-3000"), [])
                self.assertEqual(db.lookup("24.04", "git", "CVE-2026-3001"), [])

    def test_mid_query_sqlite_database_error_also_marks_other_kernel_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            tar_path = os.path.join(tmp, "osv.tar.xz")
            db_path = os.path.join(tmp, "status.sqlite")
            _build_osv_tar(
                tar_path,
                {
                    "osv/cve/2026/UBUNTU-CVE-2026-7101.json": {
                        "id": "UBUNTU-CVE-2026-7101",
                        "upstream": ["CVE-2026-7101"],
                        "modified": "2026-12-23T00:00:00Z",
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "curl"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "8.5.0-2ubuntu10.2"}]}],
                            "ecosystem_specific": {"availability": "No subscription required"},
                        }],
                    },
                    "osv/cve/2026/UBUNTU-CVE-2026-7102.json": {
                        "id": "UBUNTU-CVE-2026-7102",
                        "upstream": ["CVE-2026-7102"],
                        "modified": "2026-12-23T00:00:00Z",
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "linux"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "6.8.0-49.49"}]}],
                            "ecosystem_specific": {"availability": "No subscription required"},
                        }],
                    },
                    "osv/cve/2026/UBUNTU-CVE-2026-7103.json": {
                        "id": "UBUNTU-CVE-2026-7103",
                        "upstream": ["CVE-2026-7103"],
                        "modified": "2026-12-23T00:00:00Z",
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "linux"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "6.8.0-49.49"}]}],
                            "ecosystem_specific": {"availability": "No subscription required"},
                        }],
                    },
                    "osv/cve/2026/UBUNTU-CVE-2026-7104.json": {
                        "id": "UBUNTU-CVE-2026-7104",
                        "upstream": ["CVE-2026-7104"],
                        "modified": "2026-12-23T00:00:00Z",
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "linux"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "6.8.0-49.49"}]}],
                            "ecosystem_specific": {"availability": "No subscription required"},
                        }],
                    },
                },
                compression="xz",
            )
            ubuntu_status.update(db_path=db_path, from_tar=tar_path)

            rep_dir = os.path.join(tmp, "20261224-110010")
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            rootfs = os.path.join(tmp, "collected", "u24")
            os.makedirs(os.path.join(rootfs, "etc"), exist_ok=True)
            os.makedirs(os.path.join(rootfs, "var", "lib", "dpkg"), exist_ok=True)
            with open(os.path.join(rootfs, "etc", "os-release"), "w", encoding="utf-8") as f:
                f.write('ID=ubuntu\nVERSION_ID="24.04"\n')
            with open(os.path.join(rootfs, "var", "lib", "dpkg", "status"), "w", encoding="utf-8") as f:
                f.write(
                    "Package: curl\nStatus: install ok installed\nVersion: 8.5.0-2ubuntu10.1\n\n"
                    "Package: linux-image-6.8.0-45-generic\nStatus: install ok installed\nVersion: 6.8.0-45.45\nSource: linux (6.8.0-45.45)\n\n"
                    "Package: linux-image-6.8.0-40-generic\nStatus: install ok installed\nVersion: 6.8.0-40.40\nSource: linux (6.8.0-40.40)\n\n"
                    "Package: linux-modules-6.8.0-40-generic\nStatus: install ok installed\nVersion: 6.8.0-40.40\nSource: linux (6.8.0-40.40)\n"
                )

            _write_host(
                rep_dir,
                "u24",
                src=rootfs,
                runtime={"os_pretty": "Ubuntu 24.04.1 LTS", "kernel_running": "6.8.0-45-generic"},
                trivy_vulns=[
                    {
                        "VulnerabilityID": "CVE-2026-7101",
                        "PkgName": "curl",
                        "InstalledVersion": "8.5.0-2ubuntu10.1",
                        "FixedVersion": "8.5.0-2ubuntu10.2",
                        "Severity": "HIGH",
                    },
                    {
                        "VulnerabilityID": "CVE-2026-7102",
                        "PkgName": "linux-image-6.8.0-45-generic",
                        "InstalledVersion": "6.8.0-45.45",
                        "FixedVersion": "6.8.0-49.49",
                        "Severity": "HIGH",
                    },
                    {
                        "VulnerabilityID": "CVE-2026-7103",
                        "PkgName": "linux-image-6.8.0-40-generic",
                        "InstalledVersion": "6.8.0-40.40",
                        "FixedVersion": "6.8.0-49.49",
                        "Severity": "HIGH",
                    },
                    {
                        "VulnerabilityID": "CVE-2026-7104",
                        "PkgName": "linux-modules-6.8.0-40-generic",
                        "InstalledVersion": "6.8.0-40.40",
                        "FixedVersion": "6.8.0-49.49",
                        "Severity": "MEDIUM",
                    },
                ],
            )

            orig_lookup = ubuntu_status.UbuntuStatusDB.lookup
            call_counter = {"n": 0}

            def flaky_lookup(self_db, release, source, cve):
                call_counter["n"] += 1
                if call_counter["n"] == 1:
                    return orig_lookup(self_db, release, source, cve)
                raise sqlite3.DatabaseError("database disk image is malformed")

            with mock.patch.object(ubuntu_status.UbuntuStatusDB, "lookup", flaky_lookup):
                report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-24", ubuntu_db=db_path)

            with open(os.path.join(rep_dir, "findings.csv"), encoding="utf-8-sig", newline="") as f:
                csv_rows = list(csv.DictReader(f))

            other_kernel_rows = [r for r in csv_rows if r["KernelState"] == "other_kernel"]
            active_deb_rows = [r for r in csv_rows if r["KernelState"] != "other_kernel"]

            self.assertEqual(len(other_kernel_rows), 2)
            self.assertEqual(len(active_deb_rows), 2)

            for r in other_kernel_rows + active_deb_rows:
                self.assertEqual(r["FixStatus"], "unknown", msg=r)
                self.assertEqual(r["FixSource"], "ubuntu_db_corrupted", msg=r)
                self.assertEqual(r["Fixed"], "no", msg=r)
                self.assertEqual(r["FixedVersion"], "", msg=r)

    def test_non_ubuntu_none_and_unknown_show_canonical_scope_note_without_changing_counts(self):
        expected_note = "Canonical 官方資料只涵蓋 Ubuntu，此主機的修補狀態以掃描引擎結果為準"
        with tempfile.TemporaryDirectory() as tmp:
            tar_path = os.path.join(tmp, "osv.tar.xz")
            db_path = os.path.join(tmp, "status.sqlite")
            _build_osv_tar(
                tar_path,
                {
                    "osv/cve/2026/UBUNTU-CVE-2026-8101.json": {
                        "id": "UBUNTU-CVE-2026-8101",
                        "upstream": ["CVE-2026-8101"],
                        "modified": "2026-12-23T00:00:00Z",
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "curl"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
                        }],
                    }
                },
                compression="xz",
            )
            ubuntu_status.update(db_path=db_path, from_tar=tar_path)

            rep_dir = os.path.join(tmp, "20261224-110020")
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            # Non-Ubuntu Host 1: Rocky Linux (none + unknown + available)
            _write_host(
                rep_dir,
                "rocky9",
                runtime={"os_pretty": "Rocky Linux 9.4 (Blue Onyx)", "os_id": "rocky", "os_version_id": "9.4"},
                trivy_metadata={"OS": {"Family": "rocky", "Name": "9.4"}},
                trivy_results=[],
                grype_matches=[
                    {
                        "vulnerability": {"id": "CVE-2026-8201", "severity": "High", "fix": {"state": "fixed", "versions": ["5.2.19"]}},
                        "artifact": {"name": "django", "version": "4.2.30", "type": "python", "purl": "pkg:pypi/django@4.2.30"},
                    },
                    {
                        "vulnerability": {"id": "CVE-2026-8202", "severity": "Medium", "fix": {"state": "wont-fix", "versions": []}},
                        "artifact": {"name": "openssl", "version": "3.0.7", "type": "rpm", "purl": "pkg:rpm/rocky/openssl@3.0.7"},
                    },
                    {
                        "vulnerability": {"id": "CVE-2026-8203", "severity": "Low", "fix": {"state": "unknown", "versions": []}},
                        "artifact": {"name": "zlib", "version": "1.2.11", "type": "rpm", "purl": "pkg:rpm/rocky/zlib@1.2.11"},
                    },
                ],
            )
            # Non-Ubuntu Host 2: Alpine Linux (none + unknown)
            _write_host(
                rep_dir,
                "alpine320",
                runtime={"os_pretty": "Alpine Linux v3.20", "os_id": "alpine", "os_version_id": "3.20"},
                trivy_metadata={"OS": {"Family": "alpine", "Name": "3.20"}},
                trivy_results=[],
                grype_matches=[
                    {
                        "vulnerability": {"id": "CVE-2026-8301", "severity": "Medium", "fix": {"state": "not-fixed", "versions": []}},
                        "artifact": {"name": "busybox", "version": "1.36.1-r29", "type": "apk", "purl": "pkg:apk/alpine/busybox@1.36.1-r29"},
                    },
                    {
                        "vulnerability": {"id": "CVE-2026-8302", "severity": "Low", "fix": {"state": "unknown", "versions": []}},
                        "artifact": {"name": "musl", "version": "1.2.5-r0", "type": "apk", "purl": "pkg:apk/alpine/musl@1.2.5-r0"},
                    },
                ],
            )
            # Ubuntu Host: Ubuntu 24.04 (none + unknown) -> MUST NOT show the non-Ubuntu note
            _write_host(
                rep_dir,
                "u24",
                runtime={"os_pretty": "Ubuntu 24.04.1 LTS", "os_id": "ubuntu", "os_version_id": "24.04"},
                trivy_metadata={"OS": {"Family": "ubuntu", "Name": "24.04"}},
                trivy_vulns=[
                    {
                        "VulnerabilityID": "CVE-2026-8101",
                        "PkgName": "curl",
                        "InstalledVersion": "8.5.0-2ubuntu10.1",
                        "Severity": "MEDIUM",
                    },
                    {
                        "VulnerabilityID": "CVE-2026-8199",
                        "PkgName": "bash",
                        "InstalledVersion": "5.2.21-2ubuntu4",
                        "Severity": "LOW",
                    },
                ],
            )

            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-24", ubuntu_db=db_path)

            with open(os.path.join(rep_dir, "summary.json"), encoding="utf-8") as f:
                summary = json.load(f)
            with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                html_text = f.read()
            with open(os.path.join(rep_dir, "findings.csv"), encoding="utf-8-sig", newline="") as f:
                csv_rows = {(r["Target"], r["CVE/ID"]): r for r in csv.DictReader(f)}

            # Counts and FixStatus remain unchanged
            self.assertEqual(summary["kpis"]["active_findings"], 7)
            self.assertEqual(summary["kpis"]["fix_available"], 1)
            self.assertEqual(summary["kpis"]["fix_none"], 3)
            self.assertEqual(summary["kpis"]["fix_unknown"], 3)
            self.assertEqual(csv_rows[("rocky9", "CVE-2026-8202")]["FixStatus"], "none")
            self.assertEqual(csv_rows[("rocky9", "CVE-2026-8203")]["FixStatus"], "unknown")
            self.assertEqual(csv_rows[("alpine320", "CVE-2026-8301")]["FixStatus"], "none")
            self.assertEqual(csv_rows[("alpine320", "CVE-2026-8302")]["FixStatus"], "unknown")
            self.assertEqual(csv_rows[("u24", "CVE-2026-8101")]["FixStatus"], "none")
            self.assertEqual(csv_rows[("u24", "CVE-2026-8199")]["FixStatus"], "unknown")

            data = _extract_embedded_data(html_text)
            rows_by_key = {(r["target"], r["id"]): r for r in data["rows"]}
            self.assertEqual(rows_by_key[("rocky9", "CVE-2026-8201")]["fix_note"], "")
            self.assertEqual(rows_by_key[("rocky9", "CVE-2026-8202")]["fix_note"], expected_note)
            self.assertEqual(rows_by_key[("rocky9", "CVE-2026-8203")]["fix_note"], expected_note)
            self.assertEqual(rows_by_key[("alpine320", "CVE-2026-8301")]["fix_note"], expected_note)
            self.assertEqual(rows_by_key[("alpine320", "CVE-2026-8302")]["fix_note"], expected_note)
            self.assertEqual(rows_by_key[("u24", "CVE-2026-8101")]["fix_note"], "")
            self.assertEqual(rows_by_key[("u24", "CVE-2026-8199")]["fix_note"], "")

            cards_by_name = {c["name"]: c for c in data["target_cards"]}
            self.assertFalse(cards_by_name["rocky9"]["is_ubuntu"])
            self.assertEqual(cards_by_name["rocky9"]["fix_note"], expected_note)
            self.assertFalse(cards_by_name["alpine320"]["is_ubuntu"])
            self.assertEqual(cards_by_name["alpine320"]["fix_note"], expected_note)
            self.assertTrue(cards_by_name["u24"]["is_ubuntu"])
            self.assertEqual(cards_by_name["u24"]["fix_note"], "")

            # Verify rendered HTML in Node for both detail table (none & unknown) and host cards
            probe = """
_els['fTarget'].value = 'rocky9';
_els['fFixStatus'].value = 'none';
renderTable();
const rockyNoneHtml = _els['tbody'].innerHTML;

_els['fTarget'].value = 'rocky9';
_els['fFixStatus'].value = 'unknown';
renderTable();
const rockyUnknownHtml = _els['tbody'].innerHTML;

_els['fTarget'].value = 'alpine320';
_els['fFixStatus'].value = 'none';
renderTable();
const alpineNoneHtml = _els['tbody'].innerHTML;

_els['fTarget'].value = 'alpine320';
_els['fFixStatus'].value = 'unknown';
renderTable();
const alpineUnknownHtml = _els['tbody'].innerHTML;

_els['fTarget'].value = 'u24';
_els['fFixStatus'].value = 'all';
renderTable();
const u24TableHtml = _els['tbody'].innerHTML;

_els['hSearch'].value = 'rocky9';
renderHosts();
const rockyHostHtml = _els['hostList'].innerHTML;

_els['hSearch'].value = 'alpine320';
renderHosts();
const alpineHostHtml = _els['hostList'].innerHTML;

_els['hSearch'].value = 'u24';
renderHosts();
const u24HostHtml = _els['hostList'].innerHTML;

console.log(JSON.stringify({
  rockyNoneHtml, rockyUnknownHtml, alpineNoneHtml, alpineUnknownHtml, u24TableHtml,
  rockyHostHtml, alpineHostHtml, u24HostHtml,
}));
"""
            res = _run_report_js_probe(tmp, html_text, probe)
            self.assertIn(expected_note, res["rockyNoneHtml"])
            self.assertIn(f'title="{expected_note}"', res["rockyNoneHtml"])
            self.assertIn(expected_note, res["rockyUnknownHtml"])
            self.assertIn(f'title="{expected_note}"', res["rockyUnknownHtml"])
            self.assertIn(expected_note, res["alpineNoneHtml"])
            self.assertIn(expected_note, res["alpineUnknownHtml"])
            self.assertNotIn(expected_note, res["u24TableHtml"])
            self.assertIn(expected_note, res["rockyHostHtml"])
            self.assertIn(expected_note, res["alpineHostHtml"])
            self.assertNotIn(expected_note, res["u24HostHtml"])


if __name__ == "__main__":
    unittest.main()
