#!/usr/bin/env python3
"""Unit tests for Batch 4 (P0-2 risk sorting & host lamps, P1-1 nearest safe version & recommendations, Section 6 UI & CSV)."""
import csv
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

PACK_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PACK_DIR not in sys.path:
    sys.path.insert(0, PACK_DIR)

import report_gen  # noqa: E402
import ubuntu_status  # noqa: E402
import web_console  # noqa: E402


def _extract_embedded_data(html_text: str) -> dict:
    m = re.search(r"const DATA = (\{.*?\});\s*\n", html_text)
    if not m:
        raise AssertionError("Could not find embedded DATA JSON in report.html")
    return json.loads(m.group(1).replace("<\\/", "</"))


def _extract_script_block(html_text: str) -> str:
    m = re.search(r"<script>\s*(.*?)\s*</script>", html_text, re.DOTALL)
    if not m:
        raise AssertionError("Could not find <script> block in HTML")
    return m.group(1)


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
_els['fKev'] = _mkEl({{ value: '' }});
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
    js_path = os.path.join(tmp_dir, "probe_b4.js")
    with open(js_path, "w", encoding="utf-8") as f:
        f.write(harness)
    proc = subprocess.run([node_bin, js_path], capture_output=True, text=True, check=True)
    return json.loads(proc.stdout)


def _build_osv_tar(tar_path: str, files: dict):
    with tarfile.open(tar_path, "w:xz") as tf:
        for rel_path, content in files.items():
            raw_b = json.dumps(content).encode("utf-8")
            ti = tarfile.TarInfo(rel_path)
            ti.size = len(raw_b)
            tf.addfile(ti, io.BytesIO(raw_b))


def _write_host(
    rep_dir: str,
    name: str,
    *,
    kind: str = "host-collected",
    src: str = "",
    runtime: dict = None,
    trivy_metadata: dict = None,
    trivy_results: list = None,
    trivy_vulns: list = None,
    grype_matches: list = None,
    osv_results: list = None,
    sbom_components: list = None,
    engines_status: dict = None,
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

    if engines_status is None:
        engines_status = {e: {"status": "ok", "exit_code": 0, "reason": ""} for e in ("trivy", "syft", "grype", "osv")}
    with open(os.path.join(raw_dir, f"{name}-engines.json"), "w", encoding="utf-8") as f:
        json.dump(engines_status, f, ensure_ascii=False)

    if (engines_status.get("syft") or {}).get("status") == "ok":
        with open(os.path.join(raw_dir, f"{name}.cdx.json"), "w", encoding="utf-8") as f:
            json.dump({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": sbom_components or []}, f)

    if (engines_status.get("trivy") or {}).get("status") == "ok":
        t_doc = {"SchemaVersion": 2, "ArtifactName": name, "Results": []}
        if trivy_metadata:
            t_doc["Metadata"] = trivy_metadata
        if trivy_results is not None:
            t_doc["Results"] = trivy_results
        elif trivy_vulns is not None:
            t_doc["Results"] = [{"Target": f"{name}-os", "Type": "ubuntu", "Vulnerabilities": trivy_vulns}]
        with open(os.path.join(raw_dir, f"{name}-trivy.json"), "w", encoding="utf-8") as f:
            json.dump(t_doc, f)

    if (engines_status.get("grype") or {}).get("status") == "ok":
        with open(os.path.join(raw_dir, f"{name}-grype.json"), "w", encoding="utf-8") as f:
            json.dump({"descriptor": {"name": "grype"}, "matches": grype_matches or []}, f)

    if (engines_status.get("osv") or {}).get("status") == "ok":
        with open(os.path.join(raw_dir, f"{name}-osv.json"), "w", encoding="utf-8") as f:
            json.dump({"results": osv_results or []}, f)


class TestBatch4SortingP02(unittest.TestCase):
    """Verify unified P0-2 finding_sort_key() ordering and engine_count exclusion."""

    def test_finding_sort_key_hierarchy_and_engine_count_ignored(self):
        self.assertEqual(report_gen.EPSS_TIER_THRESHOLDS, (0.50, 0.10, 0.01))

        # Small EPSS differences within the same tier (< 0.01) must NOT override severity!
        low_high_epss = {
            "target": "h1", "id": "CVE-2026-0001", "source_package": "pkg-a",
            "excepted": False, "kev": False, "epss": 0.0032, "risk": 5.0,
            "severity": "LOW", "fix_status": "available", "engine_count": 3,
        }
        crit_low_epss = {
            "target": "h1", "id": "CVE-2026-0002", "source_package": "pkg-b",
            "excepted": False, "kev": False, "epss": 0.0031, "risk": 5.0,
            "severity": "CRITICAL", "fix_status": "none", "engine_count": 1,
        }
        # Higher EPSS tier (>= 0.10) beats CRITICAL in lower tier (< 0.01)
        med_tier1 = {
            "target": "h1", "id": "CVE-2026-0003", "source_package": "pkg-c",
            "excepted": False, "kev": False, "epss": 0.12, "risk": 1.0,
            "severity": "MEDIUM", "fix_status": "none", "engine_count": 1,
        }
        # KEV beats high EPSS tier0
        kev_low = {
            "target": "h1", "id": "CVE-2026-0004", "source_package": "pkg-d",
            "excepted": False, "kev": True, "epss": 0.001, "risk": 1.0,
            "severity": "LOW", "fix_status": "none", "engine_count": 1,
        }
        # Non-excepted always beats excepted even if excepted is KEV + CRITICAL + EPSS 0.99
        exc_kev = {
            "target": "h1", "id": "CVE-2026-0005", "source_package": "pkg-e",
            "excepted": True, "kev": True, "epss": 0.99, "risk": 99.0,
            "severity": "CRITICAL", "fix_status": "available", "engine_count": 3,
        }
        # Same tier + same severity: actionable (available/pro) beats none/unknown
        high_none = {
            "target": "h1", "id": "CVE-2026-0006", "source_package": "pkg-f",
            "excepted": False, "kev": False, "epss": 0.05, "risk": 10.0,
            "severity": "HIGH", "fix_status": "none", "engine_count": 3,
        }
        high_pro = {
            "target": "h1", "id": "CVE-2026-0007", "source_package": "pkg-g",
            "excepted": False, "kev": False, "epss": 0.02, "risk": 2.0,
            "severity": "HIGH", "fix_status": "pro", "engine_count": 1,
        }

        items = [exc_kev, low_high_epss, high_none, crit_low_epss, kev_low, med_tier1, high_pro]
        ordered = [r["id"] for r in sorted(items, key=report_gen.finding_sort_key)]
        self.assertEqual(ordered, [
            "CVE-2026-0004",  # KEV
            "CVE-2026-0003",  # EPSS tier 1 (0.12 >= 0.10)
            "CVE-2026-0007",  # EPSS tier 2, HIGH, actionable (pro)
            "CVE-2026-0006",  # EPSS tier 2, HIGH, none
            "CVE-2026-0002",  # EPSS tier 3, CRITICAL (0.0031 beats LOW 0.0032!)
            "CVE-2026-0001",  # EPSS tier 3, LOW
            "CVE-2026-0005",  # Excepted
        ])

        # Verify engine_count change produces IDENTICAL sort keys
        a = dict(crit_low_epss, engine_count=1)
        b = dict(crit_low_epss, engine_count=3)
        self.assertEqual(report_gen.finding_sort_key(a), report_gen.finding_sort_key(b))


class TestBatch4HostLampsAndKev(unittest.TestCase):
    """Verify P0-2 4-level host lamps, KEV parsing, and Grype-not-run handling."""

    def test_evaluate_host_lamp_all_four_levels_and_annotations(self):
        # 1. crit: KEV present (even LOW + none)
        r1 = report_gen.evaluate_host_lamp(
            [{"severity": "LOW", "fix_status": "none", "kev": True, "epss": 0.01}],
            grype_ran=True,
        )
        self.assertEqual(r1["level"], "crit")
        self.assertEqual(r1["label"], "先處理")
        self.assertFalse(r1["scan_incomplete"])

        # 1b. crit + incomplete (missing official index) -> annotated with specific reason
        r1b = report_gen.evaluate_host_lamp(
            [{"severity": "HIGH", "fix_status": "available", "kev": False, "epss": 0.0}],
            is_ubuntu=True,
            ubuntu_release="20.04",
            ubuntu_db_status="missing",
            grype_ran=True,
        )
        self.assertEqual(r1b["level"], "crit")
        self.assertTrue(r1b["scan_incomplete"])
        self.assertIn("先處理", r1b["label"])
        self.assertIn("掃描不完整", r1b["label"])
        self.assertIn("缺少官方索引", r1b["label"])

        # 2. incomplete (alpine323: all 4 engines ok, 5 HIGH unknown -> clear reason, no engine failure wording)
        alpine_rows = [
            {"severity": "HIGH", "fix_status": "unknown", "kev": False, "epss": 0.01}
            for _ in range(5)
        ]
        r2 = report_gen.evaluate_host_lamp(
            alpine_rows,
            incomplete_engines=[],
            is_ubuntu=False,
            grype_ran=True,
        )
        self.assertEqual(r2["level"], "incomplete")
        self.assertTrue(r2["scan_incomplete"])
        self.assertIn("5 筆高危漏洞無法確認修補狀態", r2["label"])
        self.assertNotIn("引擎", r2["label"])

        # 3. warn: EOL / reboot / other fixable / none with epss >= 0.10
        r3_epss = report_gen.evaluate_host_lamp(
            [{"severity": "MEDIUM", "fix_status": "none", "kev": False, "epss": 0.10}],
            grype_ran=True,
        )
        self.assertEqual(r3_epss["level"], "warn")
        self.assertEqual(r3_epss["label"], "排程處理")

        r3_eol = report_gen.evaluate_host_lamp([], eol=True, grype_ran=True)
        self.assertEqual(r3_eol["level"], "warn")
        self.assertEqual(r3_eol["label"], "排程處理")

        # 4. ok with HIGH none (epss < 0.10) + Grype NOT ran
        r4 = report_gen.evaluate_host_lamp(
            [{"severity": "HIGH", "fix_status": "none", "kev": False, "epss": 0.02}],
            grype_ran=False,
        )
        self.assertEqual(r4["level"], "ok")
        self.assertIn("另有 1 筆高危目前沒有修補", r4["label"])
        self.assertEqual(r4["high_none_note"], "另有 1 筆高危目前沒有修補")
        self.assertFalse(r4["kev_checked"])
        self.assertEqual(r4["kev_note"], "未檢查是否已知遭利用")

    def test_cmd_report_kev_unchecked_shows_unconfirmed_not_no_and_alpine323_lamp(self):
        with tempfile.TemporaryDirectory() as tmp:
            rep_dir = os.path.join(tmp, "20261224-140001")
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            # Host 1: alpine323 with 4 ok engines, 5 HIGH unknown -> incomplete ("5 筆高危漏洞無法確認修補狀態")
            _write_host(
                rep_dir,
                "alpine323",
                kind="container-tar",
                runtime={"os_pretty": "Alpine Linux v3.23"},
                trivy_metadata={"OS": {"Family": "alpine", "Name": "3.23"}},
                grype_matches=[
                    {
                        "vulnerability": {"id": f"CVE-2026-410{i}", "severity": "High", "fix": {"state": "unknown", "versions": []}},
                        "artifact": {"name": f"apk-pkg-{i}", "version": "1.0.0", "type": "apk"},
                    }
                    for i in range(5)
                ],
            )
            # Host 2: rocky9 with Grype not_selected (did not run) + 1 HIGH none (from Trivy/OSV) -> kev_checked=False
            _write_host(
                rep_dir,
                "rocky9-nogrype",
                runtime={"os_pretty": "Rocky Linux 9.4"},
                trivy_metadata={"OS": {"Family": "rocky", "Name": "9.4"}},
                engines_status={
                    "trivy": {"status": "ok", "exit_code": 0, "reason": ""},
                    "syft": {"status": "ok", "exit_code": 0, "reason": ""},
                    "grype": {"status": "not_selected", "exit_code": None, "reason": "not_selected"},
                    "osv": {"status": "ok", "exit_code": 0, "reason": ""},
                },
                trivy_results=[{
                    "Target": "rocky9-os",
                    "Type": "redhat",
                    "Vulnerabilities": [{
                        "VulnerabilityID": "CVE-2026-4201",
                        "PkgName": "curl",
                        "InstalledVersion": "7.76.1-29",
                        "FixedVersion": "",
                        "Severity": "MEDIUM",
                    }],
                }],
            )

            report_gen.cmd_report(rep_dir, exc_path, today_str="2026-12-24")

            with open(os.path.join(rep_dir, "summary.json"), encoding="utf-8") as f:
                summary = json.load(f)
            with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                html_text = f.read()
            data = _extract_embedded_data(html_text)
            cards = {c["name"]: c for c in data["target_cards"]}

            # alpine323 lamp & incomplete_targets
            self.assertEqual(cards["alpine323"]["level"], "incomplete")
            self.assertIn("5 筆高危漏洞無法確認修補狀態", cards["alpine323"]["label"])
            self.assertEqual(summary["kpis"]["incomplete_targets"], 1)

            # rocky9-nogrype: kev_checked=False, CSV KEV == "未確認", host card notes "未檢查是否已知遭利用"
            self.assertFalse(cards["rocky9-nogrype"]["kev_checked"])
            self.assertEqual(cards["rocky9-nogrype"]["kev_note"], "未檢查是否已知遭利用")
            self.assertIn("未檢查是否已知遭利用", html_text)

            with open(os.path.join(rep_dir, "findings.csv"), encoding="utf-8-sig", newline="") as f:
                reader = csv.DictReader(f)
                self.assertEqual(
                    reader.fieldnames,
                    [
                        "Target", "CVE/ID", "Package", "Installed", "Fixed", "FixedVersion",
                        "Severity", "EngineCount", "Engines", "EPSS", "Risk",
                        "SourcePath", "Title", "Excepted", "ExceptionReason",
                        "ExceptionStatus", "ExceptionApprover", "ExceptionTicket",
                        "SourcePackage", "FixStatus", "FixSource", "KEV", "KernelState", "AffectedPackages",
                    ],
                )
                by_target = {r["Target"]: r for r in reader}
            self.assertEqual(by_target["alpine323"]["KEV"], "no")
            self.assertEqual(by_target["rocky9-nogrype"]["KEV"], "未確認")

            # Node JS probe: #fKev filter works (yes / no / unchecked)
            probe = """
renderHosts();
const hostHtml = _els['hostList'].innerHTML;
_els['fKev'].value = 'unchecked';
renderTable();
const uncheckedCnt = filtered.length;
const uncheckedHtml = _els['tbody'].innerHTML;
_els['fKev'].value = 'no';
renderTable();
const noCnt = filtered.length;
console.log(JSON.stringify({ hostHtml, uncheckedCnt, uncheckedHtml, noCnt }));
"""
            res = _run_report_js_probe(tmp, html_text, probe)
            self.assertIn("未檢查是否已知遭利用", res["hostHtml"])
            self.assertEqual(res["uncheckedCnt"], 1)
            self.assertIn("未確認", res["uncheckedHtml"])
            self.assertEqual(res["noCnt"], 5)  # 5 alpine323 rows; rocky9-nogrype is excluded from 'no' because it is unchecked!


class TestBatch4EmbedRuleAAndRuleB(unittest.TestCase):
    """Verify build_balanced_embed() retains ALL KEV + actionable even above 3,000 AND keeps 5-status quotas."""

    def test_embed_keeps_all_kev_and_actionable_over_3000_plus_reserved_quotas(self):
        rows = []
        # 2,000 available + 1,100 pro + 150 KEV (in fix_status=none) = 3,250 mandatory rows (> 3,000!)
        for i in range(2000):
            rows.append({
                "target": "u20", "id": f"CVE-2026-A{i:04d}", "source_package": f"pkg-a-{i}",
                "eco_group": "deb", "fix_status": "available", "fixed": True, "kev": False,
                "excepted": False, "severity": "MEDIUM", "epss": 0.005, "risk": 1.0, "engine_count": 1,
            })
        for i in range(1100):
            rows.append({
                "target": "u20", "id": f"CVE-2026-P{i:04d}", "source_package": f"pkg-p-{i}",
                "eco_group": "deb", "fix_status": "pro", "fixed": True, "kev": False,
                "excepted": False, "severity": "MEDIUM", "epss": 0.005, "risk": 1.0, "engine_count": 1,
            })
        for i in range(150):
            rows.append({
                "target": "u20", "id": f"CVE-2026-K{i:04d}", "source_package": f"pkg-k-{i}",
                "eco_group": "deb", "fix_status": "none", "fixed": False, "kev": True,
                "excepted": False, "severity": "LOW", "epss": 0.001, "risk": 1.0, "engine_count": 1,
            })
        # Plus 300 non-KEV none, 300 unknown, 300 not_affected (total = 4,150)
        for st in ("none", "unknown", "not_affected"):
            for i in range(300):
                rows.append({
                    "target": "u20", "id": f"CVE-2026-{st[:1].upper()}{i:04d}", "source_package": f"pkg-{st}-{i}",
                    "eco_group": "deb", "fix_status": st, "fixed": False, "kev": False,
                    "excepted": False, "severity": "LOW", "epss": 0.001, "risk": 1.0, "engine_count": 1,
                })

        embedded = report_gen.build_balanced_embed(rows, max_rows=3000)
        emb_ids = {r["id"] for r in embedded}

        # Rule A: ALL 3,250 mandatory (KEV + available + pro) must be present without any truncation
        mandatory_ids = {r["id"] for r in rows if r["kev"] or r["fix_status"] in ("available", "pro")}
        self.assertEqual(len(mandatory_ids), 3250)
        self.assertTrue(mandatory_ids.issubset(emb_ids))

        # Rule B: every fix_status must remain filterable with reserved quota
        from collections import Counter
        st_counts = Counter(r["fix_status"] for r in embedded)
        self.assertEqual(st_counts["available"], 2000)
        self.assertEqual(st_counts["pro"], 1100)
        self.assertGreaterEqual(st_counts["none"], 150)  # 150 KEV already >= 100
        self.assertGreaterEqual(st_counts["unknown"], 100)
        self.assertGreaterEqual(st_counts["not_affected"], 100)


class TestBatch4P11NearestVersionAndRecommendations(unittest.TestCase):
    """Verify P1-1 two-step nearest safe version selection, KEV parsing, recommendations, and Section 6."""

    def test_select_nearest_fixed_same_major_vs_cross_major(self):
        # Rocky9 django 4.2.30 with [5.2.19, 6.0.4, 6.1.3] -> 5.2.19 + cross_major=True
        fv, cross = report_gen.select_nearest_fixed(["6.1.3", "5.2.19", "6.0.4"], "4.2.30")
        self.assertEqual(fv, "5.2.19")
        self.assertTrue(cross)

        # Same-major fix available alongside higher major -> pick lowest in same major, cross_major=False
        fv2, cross2 = report_gen.select_nearest_fixed(["6.0.4", "4.2.32", "4.2.31", "5.2.19"], "4.2.30")
        self.assertEqual(fv2, "4.2.31")
        self.assertFalse(cross2)

    def test_end_to_end_u20_kev_and_rocky9_django_and_section6_ui(self):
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
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:Pro:20.04:LTS", "name": "linux-kvm"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.4.0-1139.148"}]}],
                            "ecosystem_specific": {"availability": "Available with Ubuntu Pro"},
                        }],
                    },
                    "osv/cve/2026/UBUNTU-CVE-2026-53266.json": {
                        "id": "UBUNTU-CVE-2026-53266",
                        "upstream": ["CVE-2026-53266"],
                        "modified": "2026-12-23T00:00:00Z",
                        "affected": [{
                            "package": {"ecosystem": "Ubuntu:Pro:20.04:LTS", "name": "linux-kvm"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.4.0-1158.167"}]}],
                            "ecosystem_specific": {"availability": "Available with Ubuntu Pro"},
                        }],
                    },
                },
            )
            ubuntu_status.update(db_path=db_path, from_tar=tar_path)

            reports_root = os.path.join(tmp, "reports")
            rep_dir = os.path.join(reports_root, "20261224-150001")
            exc_path = os.path.join(tmp, "ignore.json")
            with open(exc_path, "w", encoding="utf-8") as f:
                json.dump({"exceptions": []}, f)

            rootfs_u20 = os.path.join(tmp, "collected", "u20")
            os.makedirs(os.path.join(rootfs_u20, "etc"), exist_ok=True)
            os.makedirs(os.path.join(rootfs_u20, "var", "lib", "dpkg"), exist_ok=True)
            with open(os.path.join(rootfs_u20, "etc", "os-release"), "w", encoding="utf-8") as f:
                f.write('ID=ubuntu\nVERSION_ID="20.04"\n')
            with open(os.path.join(rootfs_u20, "var", "lib", "dpkg", "status"), "w", encoding="utf-8") as f:
                f.write(
                    "Package: linux-image-5.4.0-1133-kvm\nStatus: install ok installed\nVersion: 5.4.0-1133.142\nSource: linux-kvm (5.4.0-1133.142)\n"
                )

            _write_host(
                rep_dir,
                "u20",
                src=rootfs_u20,
                runtime={"os_pretty": "Ubuntu 20.04.6 LTS", "kernel_running": "5.4.0-1133-kvm"},
                grype_matches=[
                    {
                        "vulnerability": {
                            "id": "CVE-2025-38352",
                            "severity": "Medium",
                            "fix": {"state": "wont-fix", "versions": []},
                            "knownExploited": [{"cve": "CVE-2025-38352", "vendorProject": "Linux"}],
                        },
                        "artifact": {"name": "linux-image-5.4.0-1133-kvm", "version": "5.4.0-1133.142", "type": "deb", "purl": "pkg:deb/ubuntu/linux-image-5.4.0-1133-kvm@5.4.0-1133.142"},
                    },
                    {
                        "vulnerability": {
                            "id": "CVE-2026-53266",
                            "severity": "High",
                            "fix": {"state": "wont-fix", "versions": []},
                            "knownExploited": [{"cve": "CVE-2026-53266", "vendorProject": "Linux"}],
                        },
                        "artifact": {"name": "linux-image-5.4.0-1133-kvm", "version": "5.4.0-1133.142", "type": "deb", "purl": "pkg:deb/ubuntu/linux-image-5.4.0-1133-kvm@5.4.0-1133.142"},
                    },
                ],
            )

            # rocky9: Django 4.2.30 with Trivy comma-separated FixedVersion + KEV unfixable curl
            _write_host(
                rep_dir,
                "rocky9",
                runtime={"os_pretty": "Rocky Linux 9.4"},
                trivy_metadata={"OS": {"Family": "rocky", "Name": "9.4"}},
                trivy_results=[{
                    "Target": "requirements.txt",
                    "Type": "pip",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2026-5101",
                            "PkgName": "Django",
                            "InstalledVersion": "4.2.30",
                            "FixedVersion": "5.2.19, 6.0.4, 6.1.3",
                            "Severity": "HIGH",
                        },
                        {
                            "VulnerabilityID": "CVE-2026-5102",
                            "PkgName": "django",
                            "InstalledVersion": "4.2.30",
                            "FixedVersion": "5.0.14, 5.2.19",
                            "Severity": "MEDIUM",
                        },
                    ],
                }],
                grype_matches=[
                    {
                        "vulnerability": {
                            "id": "CVE-2026-5201",
                            "severity": "Medium",
                            "fix": {"state": "wont-fix", "versions": []},
                            "knownExploited": [{"cve": "CVE-2026-5201"}],
                        },
                        "artifact": {"name": "openssl", "version": "3.0.7", "type": "rpm", "purl": "pkg:rpm/rocky/openssl@3.0.7"},
                    },
                ],
            )

            report_gen.cmd_report(rep_dir, exc_path, prev_source=reports_root, today_str="2026-12-24", ubuntu_db=db_path)

            with open(os.path.join(rep_dir, "summary.json"), encoding="utf-8") as f:
                summary = json.load(f)
            with open(os.path.join(rep_dir, "report.html"), encoding="utf-8") as f:
                html_text = f.read()
            data = _extract_embedded_data(html_text)

            # KPI kev_total = 3 (u20 2 KEV + rocky9 1 KEV)
            self.assertEqual(summary["kpis"]["kev_total"], 3)
            self.assertEqual(summary["kpis"]["fix_pro"], 2)

            # Check key_meta preserves fixed_candidates for django
            django_cands = summary["key_meta"]["rocky9|CVE-2026-5101|pypi|django"]["fixed_candidates"]
            self.assertEqual(django_cands, ["5.2.19", "6.0.4", "6.1.3"])

            # Check recommendations order & copy
            recs = data["top_actions"]
            # First two recommendations must be the KEV groups (u20 linux-kvm + rocky9 openssl), before non-KEV django
            self.assertEqual(len(recs), 3)
            self.assertTrue(recs[0]["has_kev"])
            self.assertTrue(recs[1]["has_kev"])
            self.assertFalse(recs[2]["has_kev"])

            rec_by_pkg = {(r["target"], r["package"]): r for r in recs}
            self.assertEqual(rec_by_pkg[("u20", "linux-kvm")]["to_ver"], "5.4.0-1158.167")
            self.assertEqual(rec_by_pkg[("u20", "linux-kvm")]["action_text"], "啟用 Ubuntu Pro 後更新 linux-kvm 至 5.4.0-1158.167")
            self.assertEqual(rec_by_pkg[("rocky9", "openssl")]["action_text"], "暫無修補，請先隔離或採取緩解措施")
            self.assertEqual(rec_by_pkg[("rocky9", "django")]["to_ver"], "5.2.19")
            self.assertTrue(rec_by_pkg[("rocky9", "django")]["cross_major"])
            self.assertEqual(rec_by_pkg[("rocky9", "django")]["action_text"], "更新 django 至 5.2.19（跨主版本，請先測試相容性）")

            # Check update_reports_index & web_console.list_reports carry kev_total, fix_pro, schema_version
            with open(os.path.join(reports_root, "index.json"), encoding="utf-8") as f:
                idx = json.load(f)
            self.assertEqual(idx[0]["kev_total"], 3)
            self.assertEqual(idx[0]["fix_pro"], 2)
            self.assertEqual(idx[0]["schema_version"], 2)

            ctx = web_console.ConsoleContext(root_dir=Path(tmp), bind="127.0.0.1", port=18473, token="")
            listed = ctx.list_reports()
            self.assertEqual(listed[0]["kev_total"], 3)
            self.assertEqual(listed[0]["fix_pro"], 2)
            self.assertEqual(listed[0]["schema_version"], 2)

            # Verify HTML KPI order (first 4 cards), #fKev filter, and credibility label
            probe = """
const kpis = Array.from(_els['kpiBox'].innerHTML.matchAll(/<div class="lbl">(.*?)<\\/div>/g)).map(m => m[1]);
_els['fKev'].value = 'yes';
renderTable();
const kevCount = filtered.length;
console.log(JSON.stringify({ kpis: kpis.slice(0, 4), kevCount, actionHtml: _els['actionList'].innerHTML }));
"""
            res = _run_report_js_probe(tmp, html_text, probe)
            self.assertEqual(res["kpis"], ["已知遭利用", "一般更新可修", "需 Ubuntu Pro", "未確認"])
            self.assertEqual(res["kevCount"], 3)
            self.assertIn("啟用 Ubuntu Pro 後更新 linux-kvm 至 5.4.0-1158.167", res["actionHtml"])
            self.assertIn("更新 django 至 5.2.19（跨主版本，請先測試相容性）", res["actionHtml"])
            self.assertIn("暫無修補，請先隔離或採取緩解措施", res["actionHtml"])
            self.assertIn("CISA KEV", html_text)
            self.assertIn("可信度", html_text)

            # Verify node --check on report.html JS and web/index.html JS
            node_bin = shutil.which("node")
            self.assertIsNotNone(node_bin)
            js_path = os.path.join(tmp, "rep_b4.js")
            with open(js_path, "w", encoding="utf-8") as f:
                f.write(_extract_script_block(html_text))
            chk = subprocess.run([node_bin, "--check", js_path], capture_output=True, text=True)
            self.assertEqual(chk.returncode, 0, msg=chk.stderr)

            with open(os.path.join(PACK_DIR, "web", "index.html"), encoding="utf-8") as f:
                idx_html = f.read()
            idx_js_path = os.path.join(tmp, "idx_b4.js")
            with open(idx_js_path, "w", encoding="utf-8") as f:
                f.write(_extract_script_block(idx_html))
            chk2 = subprocess.run([node_bin, "--check", idx_js_path], capture_output=True, text=True)
            self.assertEqual(chk2.returncode, 0, msg=chk2.stderr)

            # Verify web/guide.html step 9 text update
            with open(os.path.join(PACK_DIR, "web", "guide.html"), encoding="utf-8") as f:
                guide_html = f.read()
            self.assertIn("已知遭利用（KEV）", guide_html)
            self.assertIn("排第一順位", guide_html)
            self.assertNotIn("三工具共識 3/3", guide_html)


if __name__ == "__main__":
    unittest.main()
