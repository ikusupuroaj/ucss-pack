#!/usr/bin/env python3
"""Ubuntu Pro status (v0.3.5 spec B1-B6): probe, collection, validation and report wording."""
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

PACK_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (PACK_DIR, os.path.dirname(os.path.abspath(__file__))):
    if p not in sys.path:
        sys.path.insert(0, p)

import collector  # noqa: E402
import pro_probe  # noqa: E402
import report_gen  # noqa: E402
from test_batch4 import _extract_embedded_data, _run_report_js_probe, _write_host  # noqa: E402

FAKE_SECRETS = ("FAKE-ACCOUNT-NAME-zz1", "FAKE-CONTRACT-ID-zz2", "FAKE-TOKEN-zz3", "FAKE-MACHINE-ID-zz4")
ESM_LINE = "deb https://esm.example.invalid/ubuntu jammy-security main\n"


def _write(root, rel, text, mode=None):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    if mode is not None:
        os.chmod(path, mode)
    return path


def _fake_root(base, *, token=None, status=None, version="31.2~22.04", infra=True, apps=True):
    root = tempfile.mkdtemp(dir=base)
    _write(root, "etc/os-release", 'ID=ubuntu\nVERSION_ID="22.04"\nPRETTY_NAME="Ubuntu 22.04 LTS"\n')
    if version:
        script = "#!/bin/sh\nprintf 'ubuntu-pro-client\\tinstall ok installed\\t%s\\n'\nexit 1\n" % version
    else:
        script = "#!/bin/sh\nexit 1\n"
    _write(root, "usr/bin/dpkg-query", script, 0o755)
    if token is not None:
        _write(root, "var/lib/ubuntu-advantage/machine-token.json",
               token if isinstance(token, str) else json.dumps(token))
    if status is not None:
        _write(root, "var/lib/ubuntu-advantage/status.json", json.dumps(status))
    for name, on in (("infra", infra), ("apps", apps)):
        if on:
            _write(root, "etc/apt/sources.list.d/ubuntu-esm-%s.list" % name, ESM_LINE)
    return root


def _token(expires="2027-03-31T00:00:00Z"):
    return {"machineToken": FAKE_SECRETS[2], "machineId": FAKE_SECRETS[3],
            "machineTokenInfo": {"accountInfo": {"name": FAKE_SECRETS[0]},
                                 "contractInfo": {"id": FAKE_SECRETS[1], "effectiveTo": expires}}}


def _remote_probe(root, env=None):
    """Run the metadata half of the real remote script with the real /bin/sh."""
    script = collector._build_remote_collect_script("n1", [], pro_root=root)
    script = script.split("printf '===UCSS_TAR_BEGIN_")[0]
    proc = subprocess.run(["/bin/sh", "-s"], input=script.encode("utf-8"), capture_output=True,
                          env=env, check=True, timeout=60)
    meta = collector._parse_metadata_sections(proc.stdout.decode("utf-8", "replace"), "n1")
    return json.loads(meta["pro_status"]), proc


def _view(**kw):
    pro = {"v": 1, "attached": True, "esm_infra": "enabled", "esm_apps": "enabled",
           "expires": "2027-03-31", "collected_at": "2026-12-24"}
    pro.update(kw)
    return report_gen.pro_view(pro_probe.sanitize(pro), "2026-12-24")


class TestProStatus(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_b1_attached_branches(self):
        attached = {"attached": True}
        cases = [
            (dict(token=_token()), True, "token_file", "2027-03-31"),
            (dict(status=attached, version="27.10.1~16.04.1"), True, "status_cache", None),
            (dict(status=attached, version="27.11~16.04.1"), None, "none", None),
            (dict(version="27.11~16.04.1"), False, "version_rule", None),
            (dict(token="{broken", version=None), None, "none", None),
            (dict(version=None), False, "no_client", None),
            (dict(version="31.2"), False, "version_rule", None),
            (dict(version="27.10", status={"attached": False}), None, "none", None),
            (dict(token="{broken"), None, "none", None),
        ]
        for kwargs, want, basis, expires in cases:
            with self.subTest(kwargs=kwargs):
                got, _ = _remote_probe(_fake_root(self.tmp, **kwargs))
                self.assertEqual((got["attached"], got["basis"], got["expires"]), (want, basis, expires))
        root = _fake_root(self.tmp)
        os.remove(os.path.join(root, "usr/bin/dpkg-query"))  # cannot tell -> never "not attached"
        self.assertIsNone(_remote_probe(root)[0]["attached"])

    def test_b1_service_branches(self):
        def services(root):
            got, _ = _remote_probe(root)
            return got["esm_infra"], got["esm_apps"]

        self.assertEqual(services(_fake_root(self.tmp, token=_token())), ("enabled", "enabled"))
        self.assertEqual(services(_fake_root(self.tmp, version=None)), ("disabled", "disabled"))
        self.assertEqual(services(_fake_root(self.tmp, version="27.10")), ("unknown", "unknown"))

        root = _fake_root(self.tmp, token=_token(), infra=False, apps=False,
                          status={"services": [{"name": "esm-apps", "status": "n/a"}]})
        self.assertEqual(services(root), ("disabled", "n/a"))
        src = "etc/apt/sources.list.d/ubuntu-esm-infra"
        _write(root, src + ".list", "# " + ESM_LINE)
        self.assertEqual(services(root)[0], "disabled")
        stanza = "Types: deb\nURIs: https://esm.example.invalid/ubuntu\nSuites: jammy\n"
        _write(root, src + ".sources", stanza + "Enabled: no\n")
        self.assertEqual(services(root)[0], "disabled")
        _write(root, src + ".sources", "# comment\n" + stanza)
        self.assertEqual(services(root)[0], "enabled")

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root can read everything")
    def test_b1_unreadable_source_is_unknown(self):
        root = _fake_root(self.tmp, token=_token())
        os.chmod(os.path.join(root, "etc/apt/sources.list.d/ubuntu-esm-apps.list"), 0)
        self.assertEqual(_remote_probe(root)[0]["esm_apps"], "unknown")

    def test_b1_production_script_takes_no_root_and_is_ascii(self):
        script = collector._build_remote_collect_script("n1", [])
        self.assertIn("python3 -I -B -c ", script)
        self.assertIn("\n' </dev/null 2>/dev/null || true", script)
        with open(pro_probe.__file__, "rb") as f:
            source = f.read()
        source.decode("ascii")
        self.assertNotIn(b"environ", source)
        self.assertNotIn(b'f"', source)

    def _pack(self, root, app, use_python=False):
        """Run the real packing half against a fake root; return {member: bytes}."""
        app_paths = collector.normalize_app_paths([app])
        script = collector._build_remote_collect_script("n1", app_paths, pro_root=root)
        pack = script.split("printf '===UCSS_TAR_BEGIN_n1===\\n'")[1]
        if use_python:
            pack = pack.replace("command -v tar", "false")
        out = subprocess.run(["/bin/sh", "-s"], input=pack.encode("utf-8"), capture_output=True, timeout=60)
        with tarfile.open(fileobj=io.BytesIO(out.stdout)) as tf:
            return {m.name: (tf.extractfile(m).read() if m.isfile() else b"") for m in tf.getmembers()}

    def test_b2_app_paths_never_pack_pro_files(self):
        root = os.path.realpath(_fake_root(self.tmp, token=_token(), status={"account": FAKE_SECRETS[0]}))
        secret = " ".join(FAKE_SECRETS)
        _write(root, "var/lib/ubuntu-advantage/private/machine-token.json", secret)
        _write(root, "etc/apt/auth.conf.d/90ubuntu-advantage", secret)
        _write(root, "var/log/ubuntu-advantage.log.1", secret)
        _write(root, "var/log/ubuntu-pro.log", secret)
        _write(root, "etc/apt/auth.conf", secret)
        for rel in ("var/lib/myapp/r.txt", "etc/myapp/r.txt", "srv/app/r.txt", "srv/ubuntu-project/r.txt"):
            _write(root, rel, "x==1\n")
        os.symlink(os.path.join(root, "var/lib"), os.path.join(root, "srv/lib"))
        os.symlink(os.path.join(root, "var/lib/ubuntu-advantage"), os.path.join(root, "srv/app/link"))
        os.symlink(os.path.join(root, "var/lib/ubuntu-advantage"), os.path.join(root, "srv/alias"))
        keep = {"/var": "var/lib/myapp/r.txt", "//var/lib": "var/lib/myapp/r.txt", "/etc": "etc/myapp/r.txt",
                "/srv/app": "srv/app/r.txt", "/srv/ubuntu-project": "srv/ubuntu-project/r.txt"}
        drop = ("/var/lib/ubuntu-advantage", "//var/lib/ubuntu-advantage", "/srv/lib/ubuntu-advantage", "/srv/alias",
                "/srv/alias/private", "/srv/alias/status.json", "/srv/lib/ubuntu-advantage/machine-token.json",
                "/etc/apt", "/etc/apt/auth.conf", "/var/log")
        for use_python in (False, True):
            for app in (*keep, *drop):
                with self.subTest(app=app, use_python=use_python):
                    files = self._pack(root, app, use_python)
                    self.assertFalse([n for n, body in files.items() if any(x.encode() in body for x in FAKE_SECRETS)])
                    self.assertIn("etc/os-release", files)
                    if app in keep:
                        self.assertIn(keep[app], files)

    def test_b2_leftovers_without_the_client_are_dropped_too(self):
        for rel, app in (("etc/apt/auth.conf", "/etc"), ("var/log/ubuntu-pro.log", "/var/log"),
                         ("var/log/ubuntu-advantage.log.2.gz", "/var")):
            root = os.path.realpath(tempfile.mkdtemp(dir=self.tmp))
            _write(root, "etc/os-release", "ID=ubuntu\n")
            _write(root, "var/log/myapp.log", "x\n")
            _write(root, rel, FAKE_SECRETS[0])
            for use_python in (False, True):
                with self.subTest(rel=rel, use_python=use_python):
                    self.assertNotIn(rel, self._pack(root, app, use_python))

    def test_b1_half_installed_client_is_unknown(self):
        root = _fake_root(self.tmp)
        _write(root, "usr/bin/dpkg-query",
               "#!/bin/sh\nprintf 'ubuntu-pro-client\\tinstall ok half-configured\\t31.2\\n'\n", 0o755)
        self.assertIsNone(_remote_probe(root)[0]["attached"])

    def test_b2_secrets_never_leave_and_local_wiring(self):
        root = _fake_root(self.tmp, token=_token(), status={"attached": True, "account": FAKE_SECRETS[0]})
        real_build = collector._build_remote_collect_script

        def fake_build(nonce, app_paths, pro_root=""):
            head = real_build(nonce, app_paths, pro_root=root).split("printf '===UCSS_TAR_BEGIN_")[0]
            # a buggy or hostile target may send extra fields: the collecting side must drop them
            evil = json.dumps({"v": 1, "attached": True, "expires": "2027-03-31", "account": FAKE_SECRETS[0]})
            self.assertIn("emit_sec pro_status\n", head)
            head = head.replace("emit_sec pro_status\n", "emit_sec pro_status\nprintf '%s' '" + evil + "'\nfalse && ")
            return head + "printf '===UCSS_TAR_BEGIN_%s===\\n'\ntar -C '%s' -czf - etc/os-release\n" % (nonce, root)

        batch = os.path.join(self.tmp, "batch")
        with mock.patch.object(collector, "_build_remote_collect_script", fake_build), \
                mock.patch.object(collector, "build_ssh_cmd", lambda h: ["env"]):
            result = collector._collect_single_host({"alias": "demo"}, batch)
        self.assertTrue(result["ok"], result)
        host_dir = os.path.join(batch, "demo")
        with open(os.path.join(host_dir, "meta/pro_status.json"), encoding="utf-8") as f:
            saved = json.load(f)
        self.assertEqual((saved["attached"], saved["expires"]), (True, "2027-03-31"))

        rep = os.path.join(self.tmp, "reports", "r1")
        _write_host(rep, "demo", src=host_dir)
        rt_path = os.path.join(rep, "raw", "demo-runtime.json")
        self._collect_dir_runtime(host_dir, rt_path)
        report_gen.cmd_report(rep, os.path.join(self.tmp, "none.json"), today_str="2026-12-24")

        texts = [json.dumps(result, ensure_ascii=False)]
        for base in (batch, rep):
            for d, _, files in os.walk(base):
                for name in files:
                    with open(os.path.join(d, name), encoding="utf-8", errors="replace") as f:
                        texts.append(f.read())
        for secret in FAKE_SECRETS:
            self.assertFalse(any(secret in t for t in texts), secret)
        with open(os.path.join(rep, "summary.json"), encoding="utf-8") as f:
            self.assertTrue(json.load(f)["pro_status"]["demo"]["attached"])
        with open(rt_path, encoding="utf-8") as f:
            self.assertTrue(json.load(f)["pro_status"]["attached"])
        with open(os.path.join(PACK_DIR, "scanpack.sh"), encoding="utf-8") as f:
            self.assertIn('pro_probe.probe("/")', f.read())

    def _collect_dir_runtime(self, src, out):
        with open(os.path.join(PACK_DIR, "scanpack.sh"), encoding="utf-8") as f:
            sh = f.read()
        start = sh.index("collect_dir_runtime() {")
        func = sh[start:sh.index("\nPY\n}\n", start) + 6]
        env = dict(os.environ, PACK_DIR=PACK_DIR, PYTHONDONTWRITEBYTECODE="1")
        subprocess.run(["bash", "-c", func + 'collect_dir_runtime "$1" "$2"', "x", src, out], env=env, check=True)

    def test_b3_read_only_and_never_calls_pro(self):
        root = _fake_root(self.tmp, token=_token())
        marker = os.path.join(self.tmp, "called")
        fake_bin = os.path.join(self.tmp, "bin")
        for name in ("pro", "ua"):
            for where in (fake_bin, os.path.join(root, "usr/bin")):
                _write(where, name, "#!/bin/sh\necho x >> '%s'\n" % marker, 0o755)

        def snapshot():
            out = {}
            for d, dirs, files in os.walk(root):
                for n in dirs + files:
                    st = os.lstat(os.path.join(d, n))
                    out[os.path.join(d, n)] = (stat.S_IFMT(st.st_mode), st.st_size, st.st_mtime_ns)
            return out

        before = snapshot()
        env = dict(os.environ, PATH=fake_bin + os.pathsep + os.environ["PATH"], HOME=self.tmp,
                   UCSS_PRO_ROOT="/nonexistent")
        got, _ = _remote_probe(root, env=env)
        self.assertTrue(got["attached"])  # environment does not redirect the probe
        self.assertFalse(os.path.exists(marker))
        self.assertEqual(snapshot(), before)

    def test_b4_bad_data_is_unknown_and_not_injected(self):
        evil = "<img src=x onerror=alert(1)>"
        for bad in (None, [], "x", {"v": 2, "attached": False}, {"v": True}):
            self.assertEqual(pro_probe.sanitize(bad), {})
        clean = pro_probe.sanitize({"v": 1, "attached": "false", "expires": evil, "client_version": evil,
                                    "esm_infra": evil, "basis": evil, "token": evil})
        self.assertNotIn(evil, json.dumps(clean))
        self.assertIsNone(clean["attached"])
        self.assertNotIn("token", clean)

        rep = os.path.join(self.tmp, "reports", "r1")
        _write_host(rep, "old")
        _write_host(rep, "evil", runtime={"pro_status": {"v": 1, "attached": evil, "expires": evil}})
        _write_host(rep, "junk", runtime={"pro_status": evil})
        src = tempfile.mkdtemp(dir=self.tmp)
        _write(src, "meta/pro_status.json", "[" * 60000)
        rt_path = os.path.join(self.tmp, "rt.json")
        self._collect_dir_runtime(src, rt_path)
        with open(rt_path, encoding="utf-8") as f:
            self.assertEqual(json.load(f)["pro_status"], {})
        report_gen.cmd_report(rep, os.path.join(self.tmp, "none.json"), today_str="2026-12-24")
        with open(os.path.join(rep, "report.html"), encoding="utf-8") as f:
            html_text = f.read()
        cards = {c["name"]: c["pro_text"] for c in _extract_embedded_data(html_text)["target_cards"]}
        self.assertEqual(cards, {"old": "未確認（採集資料沒有這項，請重新採集）", "evil": "未確認", "junk": "未確認"})
        self.assertNotIn(evil, html_text)

    def test_b5_card_and_action_wording(self):
        cases = [
            ({}, "已啟用（至 2027-03-31）", "已啟用 Ubuntu Pro，直接更新 x 至 2"),
            ({"expires": "9999-12-31"}, "已啟用", "已啟用 Ubuntu Pro，直接更新 x 至 2"),
            ({"esm_apps": "disabled"}, "已啟用，但 esm-apps 未開啟", "開啟 esm-apps 後更新 x 至 2"),
            ({"expires": "2026-12-23"}, "已過期（2026-12-23）", "續約 Ubuntu Pro 後更新 x 至 2"),
            ({"expires": "2026-12-24"}, "已啟用（至 2026-12-24）", "已啟用 Ubuntu Pro，直接更新 x 至 2"),
            ({"attached": False}, "未啟用", "啟用 Ubuntu Pro 後更新 x 至 2"),
            ({"attached": None}, "未確認", "啟用 Ubuntu Pro 後更新 x 至 2（尚未確認是否已啟用）"),
            ({"esm_apps": "n/a"}, "已啟用（至 2027-03-31）", "已啟用 Ubuntu Pro，直接更新 x 至 2"),
            ({"esm_apps": "unknown"}, "已啟用，但 esm-apps 狀態未確認", "確認 esm-apps 已開啟後更新 x 至 2"),
        ]
        for kw, card, action in cases:
            with self.subTest(kw=kw):
                view = _view(**kw)
                self.assertEqual(view["text"], card)
                self.assertEqual(report_gen.pro_action_text(view, "x", "2"), action)
        self.assertEqual(report_gen.pro_summary_text(["on", "partial", "off", "expired"]),
                         "Ubuntu Pro：已啟用 2 台、未啟用 1 台、已過期 1 台")
        self.assertEqual(report_gen.pro_summary_text([]), "")

    def test_b5_csv_and_recommendation_order_unchanged(self):
        def row(target, pkg, status, kev=False):
            return {"target": target, "source_package": pkg, "eco_group": "deb", "fix_status": status,
                    "fixed_version": "2", "version": "1", "id": "CVE-" + pkg, "severity": "HIGH",
                    "kev": kev, "engine_count": 1, "epss": 0.0, "risk": 0.0}

        rows = [row("h1", "a", "pro"), row("h1", "b", "available"), row("h2", "c", "pro", True)]
        base = report_gen.build_recommendations_with_total(rows)
        with_pro = report_gen.build_recommendations_with_total(rows, pro_views={"h1": _view(), "h2": _view()})
        key = lambda res: [(g["target"], g["package"], g["to_ver"], g["needs_pro"]) for g in res[0]]
        self.assertEqual((key(base), base[1]), (key(with_pro), with_pro[1]))
        self.assertEqual({g["package"]: g["action_text"] for g in with_pro[0]}["b"], "更新 b 至 2")

        vuln = {"VulnerabilityID": "CVE-2026-0001", "PkgName": "openssl", "InstalledVersion": "3.0.2-0ubuntu1",
                "FixedVersion": "3.0.2-0ubuntu1.1+esm1", "Severity": "HIGH"}
        outputs = []
        for i, runtime in enumerate(({}, {"pro_status": {"v": 1, "attached": False}})):
            rep = os.path.join(self.tmp, "run%d" % i, "r")
            _write_host(rep, "h1", trivy_vulns=[vuln], runtime=runtime)
            report_gen.cmd_report(rep, os.path.join(self.tmp, "none.json"), today_str="2026-12-24")
            with open(os.path.join(rep, "findings.csv"), "rb") as f:
                csv_bytes = f.read()
            with open(os.path.join(rep, "report.html"), encoding="utf-8") as f:
                data = _extract_embedded_data(f.read())
            outputs.append((csv_bytes, [(a["target"], a["package"], a["to_ver"]) for a in data["top_actions"]],
                            [c["level"] for c in data["target_cards"]]))
        self.assertEqual(outputs[0], outputs[1])
        self.assertEqual(data["pro_summary"], "Ubuntu Pro：未啟用 1 台")

    def test_b6_not_applicable(self):
        rep = os.path.join(self.tmp, "reports", "r1")
        off = {"v": 1, "attached": False}
        _write_host(rep, "rocky", runtime={"os_id": "rocky", "os_pretty": "Rocky Linux 9", "pro_status": off})
        _write_host(rep, "alpine", runtime={"os_id": "alpine", "os_pretty": "Alpine Linux", "pro_status": off})
        _write_host(rep, "img", kind="container-tar", runtime={"os_id": "ubuntu", "pro_status": off})
        report_gen.cmd_report(rep, os.path.join(self.tmp, "none.json"), today_str="2026-12-24")
        with open(os.path.join(rep, "report.html"), encoding="utf-8") as f:
            html_text = f.read()
        data = _extract_embedded_data(html_text)
        self.assertEqual({c["name"]: c["pro_text"] for c in data["target_cards"]},
                         {"rocky": "不適用", "alpine": "不適用", "img": "不適用"})
        self.assertEqual(data["pro_summary"], "")
        shown = _run_report_js_probe(self.tmp, html_text,
                                     "console.log(JSON.stringify({h: _els['hostList'].innerHTML}));")
        self.assertIn("<b>Ubuntu Pro</b>不適用</div>", shown["h"])


if __name__ == "__main__":
    unittest.main()
