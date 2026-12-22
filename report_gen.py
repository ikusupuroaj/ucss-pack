#!/usr/bin/env python3
"""
scanner-pack/report_gen.py
Pure Python standard-library report & diff generator for Ubuntu Multi-Scanner Pack.
- Zero external dependencies
- Zero hardcoded CVE IDs or kernel module names
- Normalizes UBUNTU-CVE-* / DEBIAN-CVE-* to CVE-* while keeping the prefix removed cleanly
- Generates 4-layer decision-maker standalone HTML (Canonical/Vanilla palette per DESIGN.md)
"""
import csv
import html
import json
import os
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone, timedelta

TZ_TPE = timezone(timedelta(hours=8))

SEV_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NEGLIGIBLE": 0, "UNKNOWN": 0}


def now_tpe() -> str:
    return datetime.now(TZ_TPE).strftime("%Y-%m-%d %H:%M:%S CST (+0800)")


def norm_id(vid: str) -> str:
    if not vid:
        return ""
    for pfx in ("UBUNTU-", "DEBIAN-"):
        if vid.startswith(pfx + "CVE-"):
            return vid[len(pfx):]
    return vid


def norm_sev(s: str) -> str:
    if not s:
        return "UNKNOWN"
    u = s.upper()
    if u in SEV_ORDER:
        return u
    return "UNKNOWN"


def load_json_safe(path: str):
    if not path or not os.path.exists(path) or os.path.getsize(path) == 0:
        return None
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        raw = f.read()
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        dec = json.JSONDecoder()
        obj, _ = dec.raw_decode(raw)
        return obj


def load_exceptions(path: str) -> list:
    if not path or not os.path.exists(path):
        return []
    data = load_json_safe(path)
    if isinstance(data, list):
        return data
    if isinstance(data, dict) and isinstance(data.get("exceptions"), list):
        return data["exceptions"]
    return []


def is_exception_match(exc_list: list, target: str, cve_id: str, pkg: str) -> dict | None:
    for e in exc_list:
        ecve = norm_id(str(e.get("id") or e.get("cve") or ""))
        if not ecve or ecve != cve_id:
            continue
        etgt = str(e.get("target") or "*")
        epkg = str(e.get("package") or "*")
        if etgt != "*" and etgt != target:
            continue
        if epkg != "*" and epkg != pkg:
            continue
        return e
    return None


def parse_runtime(rt_path: str) -> dict:
    data = load_json_safe(rt_path)
    if not isinstance(data, dict):
        return {
            "os_pretty": "未知 / 容器映像",
            "kernel_running": "N/A",
            "reboot_required": False,
            "reboot_pkgs": [],
            "livepatch": "N/A",
            "eol": False,
            "eol_note": "",
            "modules": [],
        }
    return {
        "os_pretty": data.get("os_pretty") or "未知",
        "kernel_running": data.get("kernel_running") or "N/A",
        "reboot_required": bool(data.get("reboot_required")),
        "reboot_pkgs": data.get("reboot_pkgs") or [],
        "livepatch": data.get("livepatch") or "N/A",
        "eol": bool(data.get("eol")),
        "eol_note": data.get("eol_note") or "",
        "modules": data.get("modules") or [],
    }


def parse_trivy(path: str, target: str, findings: dict, engine_counts: dict, raw_totals: dict):
    d = load_json_safe(path)
    if not d:
        return
    total = 0
    for res in d.get("Results") or []:
        for v in res.get("Vulnerabilities") or []:
            total += 1
            cid = norm_id(v.get("VulnerabilityID") or "")
            pkg = v.get("PkgName") or ""
            ver = v.get("InstalledVersion") or ""
            fixed_ver = v.get("FixedVersion") or ""
            sev = norm_sev(v.get("Severity") or "")
            key = (target, cid, pkg)
            rec = findings.setdefault(key, {
                "target": target,
                "id": cid,
                "package": pkg,
                "version": ver,
                "fixed_version": fixed_ver,
                "fixed": bool(fixed_ver),
                "severity": sev,
                "epss": 0.0,
                "risk": 0.0,
                "ecos": set(),
                "engines": set(),
                "title": (v.get("Title") or v.get("Description") or "")[:140],
            })
            rec["engines"].add("trivy")
            rec["ecos"].add(res.get("Type") or "os")
            if fixed_ver and not rec["fixed_version"]:
                rec["fixed_version"] = fixed_ver
                rec["fixed"] = True
            if SEV_ORDER.get(sev, 0) > SEV_ORDER.get(rec["severity"], 0):
                rec["severity"] = sev
    raw_totals[(target, "trivy")] = total
    engine_counts["trivy"] += total


def parse_grype(path: str, target: str, findings: dict, engine_counts: dict, raw_totals: dict):
    d = load_json_safe(path)
    if not d:
        return
    matches = d.get("matches") or []
    raw_totals[(target, "grype")] = len(matches)
    engine_counts["grype"] += len(matches)
    for m in matches:
        v = m.get("vulnerability") or {}
        a = m.get("artifact") or {}
        cid = norm_id(v.get("id") or "")
        # Prefer CVE alias if relatedVulnerabilities has one
        for rv in m.get("relatedVulnerabilities") or []:
            rvid = rv.get("id") or ""
            if rvid.startswith("CVE-") and not cid.startswith("CVE-"):
                cid = rvid
                break
        pkg = a.get("name") or ""
        ver = a.get("version") or ""
        fix_obj = v.get("fix") or {}
        is_fixed = fix_obj.get("state") == "fixed"
        fixed_ver = ",".join(fix_obj.get("versions") or []) if is_fixed else ""
        sev = norm_sev(v.get("severity") or "")
        epss_val = 0.0
        for e in v.get("epss") or []:
            try:
                epss_val = max(epss_val, float(e.get("epss") or 0.0))
            except (TypeError, ValueError):
                pass
        try:
            risk_val = float(v.get("risk") or 0.0)
        except (TypeError, ValueError):
            risk_val = 0.0
        key = (target, cid, pkg)
        rec = findings.setdefault(key, {
            "target": target,
            "id": cid,
            "package": pkg,
            "version": ver,
            "fixed_version": fixed_ver,
            "fixed": is_fixed,
            "severity": sev,
            "epss": epss_val,
            "risk": risk_val,
            "ecos": set(),
            "engines": set(),
            "title": (v.get("description") or "")[:140],
        })
        rec["engines"].add("grype")
        rec["ecos"].add(a.get("type") or "pkg")
        rec["epss"] = max(rec["epss"], epss_val)
        rec["risk"] = max(rec["risk"], risk_val)
        if is_fixed and not rec["fixed"]:
            rec["fixed"] = True
            rec["fixed_version"] = fixed_ver
        if SEV_ORDER.get(sev, 0) > SEV_ORDER.get(rec["severity"], 0):
            rec["severity"] = sev


def parse_osv(path: str, target: str, findings: dict, engine_counts: dict, raw_totals: dict):
    d = load_json_safe(path)
    if not d:
        return
    total_groups = 0
    for res in d.get("results") or []:
        for p in res.get("packages") or []:
            pm = p.get("package") or {}
            pkg = pm.get("name") or ""
            ver = pm.get("version") or ""
            eco = pm.get("ecosystem") or "osv"
            vulns_by_id = {v.get("id"): v for v in (p.get("vulnerabilities") or []) if v.get("id")}
            for g in p.get("groups") or []:
                total_groups += 1
                gids = g.get("ids") or []
                aliases = g.get("aliases") or []
                # Pick normalized CVE-* if present
                cid = ""
                for candidate in list(gids) + list(aliases):
                    nc = norm_id(candidate)
                    if nc.startswith("CVE-"):
                        cid = nc
                        break
                if not cid and gids:
                    cid = norm_id(gids[0])
                max_sev_raw = str(g.get("max_severity") or "")
                sev = "UNKNOWN"
                try:
                    score = float(max_sev_raw)
                    if score >= 9.0:
                        sev = "CRITICAL"
                    elif score >= 7.0:
                        sev = "HIGH"
                    elif score >= 4.0:
                        sev = "MEDIUM"
                    elif score > 0:
                        sev = "LOW"
                except ValueError:
                    sev = norm_sev(max_sev_raw)
                fixed_vers = []
                title = ""
                for gid in gids:
                    v = vulns_by_id.get(gid) or {}
                    if not title and v.get("summary"):
                        title = v.get("summary")[:140]
                    for aff in v.get("affected") or []:
                        for rng in aff.get("ranges") or []:
                            for ev in rng.get("events") or []:
                                if "fixed" in ev and ev["fixed"]:
                                    fixed_vers.append(str(ev["fixed"]))
                is_fixed = len(fixed_vers) > 0
                fixed_ver = ",".join(sorted(set(fixed_vers))[:2])
                key = (target, cid, pkg)
                rec = findings.setdefault(key, {
                    "target": target,
                    "id": cid,
                    "package": pkg,
                    "version": ver,
                    "fixed_version": fixed_ver,
                    "fixed": is_fixed,
                    "severity": sev,
                    "epss": 0.0,
                    "risk": 0.0,
                    "ecos": set(),
                    "engines": set(),
                    "title": title,
                })
                rec["engines"].add("osv")
                rec["ecos"].add(eco)
                if is_fixed and not rec["fixed"]:
                    rec["fixed"] = True
                    rec["fixed_version"] = fixed_ver
                if SEV_ORDER.get(sev, 0) > SEV_ORDER.get(rec["severity"], 0):
                    rec["severity"] = sev
    raw_totals[(target, "osv")] = total_groups
    engine_counts["osv"] += total_groups


def cmd_report(report_dir: str, exceptions_path: str):
    raw_dir = os.path.join(report_dir, "raw")
    meta_path = os.path.join(report_dir, "targets.json")
    targets = load_json_safe(meta_path) or []
    exc_list = load_exceptions(exceptions_path)

    findings = {}
    engine_counts = Counter()
    raw_totals = {}
    runtimes = {}

    for t in targets:
        name = t["name"]
        runtimes[name] = parse_runtime(os.path.join(raw_dir, f"{name}-runtime.json"))
        runtimes[name]["kind"] = t.get("kind") or "host"
        parse_trivy(os.path.join(raw_dir, f"{name}-trivy.json"), name, findings, engine_counts, raw_totals)
        parse_grype(os.path.join(raw_dir, f"{name}-grype.json"), name, findings, engine_counts, raw_totals)
        parse_osv(os.path.join(raw_dir, f"{name}-osv.json"), name, findings, engine_counts, raw_totals)

    rows = []
    exc_hit_count = 0
    for rec in findings.values():
        exc = is_exception_match(exc_list, rec["target"], rec["id"], rec["package"])
        eng_list = sorted(rec["engines"])
        item = {
            "target": rec["target"],
            "id": rec["id"],
            "package": rec["package"],
            "version": rec["version"],
            "fixed_version": rec["fixed_version"],
            "fixed": rec["fixed"],
            "severity": rec["severity"],
            "epss": round(rec["epss"], 4),
            "risk": round(rec["risk"], 2),
            "ecos": sorted(rec["ecos"]),
            "engines": eng_list,
            "engine_count": len(eng_list),
            "title": rec["title"],
            "excepted": bool(exc),
            "exception_reason": (exc or {}).get("reason") or "",
            "exception_expires": (exc or {}).get("expires") or "",
        }
        if item["excepted"]:
            exc_hit_count += 1
        rows.append(item)

    # Priority sort: active first, multi-engine consensus, fixed, severity, risk/epss
    rows.sort(key=lambda r: (
        1 if r["excepted"] else 0,
        -r["engine_count"],
        -(1 if r["fixed"] else 0),
        -SEV_ORDER.get(r["severity"], 0),
        -r["risk"],
        -r["epss"],
        r["target"],
        r["id"],
    ))

    # Write CSV
    csv_path = os.path.join(report_dir, "findings.csv")
    with open(csv_path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["Target", "CVE/ID", "Package", "Installed", "Fixed", "FixedVersion", "Severity", "EngineCount", "Engines", "EPSS", "Risk", "Excepted", "ExceptionReason"])
        for r in rows:
            w.writerow([
                r["target"], r["id"], r["package"], r["version"],
                "yes" if r["fixed"] else "no", r["fixed_version"], r["severity"],
                r["engine_count"], ",".join(r["engines"]), r["epss"], r["risk"],
                "yes" if r["excepted"] else "no", r["exception_reason"],
            ])

    # Compute executive KPIs & per-target verdict
    active_rows = [r for r in rows if not r["excepted"]]
    high_fixable = [r for r in active_rows if r["fixed"] and r["severity"] in ("CRITICAL", "HIGH")]
    consensus_3 = sum(1 for r in active_rows if r["engine_count"] >= 3)
    consensus_2 = sum(1 for r in active_rows if r["engine_count"] == 2)
    single_1 = sum(1 for r in active_rows if r["engine_count"] == 1)

    target_cards = []
    blindspots = []
    reboot_count = 0
    eol_count = 0
    for t in targets:
        name = t["name"]
        rt = runtimes[name]
        t_rows = [r for r in active_rows if r["target"] == name]
        t_hi_fix = sum(1 for r in t_rows if r["fixed"] and r["severity"] in ("CRITICAL", "HIGH"))
        t_fix = sum(1 for r in t_rows if r["fixed"])
        t_trivy = raw_totals.get((name, "trivy"), 0)
        t_grype = raw_totals.get((name, "grype"), 0)
        t_osv = raw_totals.get((name, "osv"), 0)
        if rt["reboot_required"]:
            reboot_count += 1
        if rt["eol"]:
            eol_count += 1
        if (t_trivy == 0 and t_grype > 50) or (t_osv == 0 and t_grype > 50):
            blindspots.append(f"{name}: Trivy={t_trivy}, Grype={t_grype}, OSV={t_osv}（注意單一工具可能回報 0 筆的掃描盲區）")
        if t_hi_fix > 0:
            level, label = "crit", "需立即處置"
        elif rt["reboot_required"]:
            level, label = "warn", "建議排程重開機"
        elif rt["eol"]:
            level, label = "warn", "已 EOL 需評估升級/ESM"
        else:
            level, label = "ok", "低風險 / 觀察中"
        target_cards.append({
            "name": name,
            "kind": rt["kind"],
            "level": level,
            "label": label,
            "os_pretty": rt["os_pretty"],
            "kernel_running": rt["kernel_running"],
            "reboot_required": rt["reboot_required"],
            "reboot_pkgs": rt["reboot_pkgs"],
            "livepatch": rt["livepatch"],
            "eol": rt["eol"],
            "eol_note": rt["eol_note"],
            "active_total": len(t_rows),
            "fixable_total": t_fix,
            "high_fixable": t_hi_fix,
            "trivy": t_trivy,
            "grype": t_grype,
            "osv": t_osv,
            "module_count": len(rt["modules"]),
            "modules": rt["modules"],
        })

    # Top 5 Action Plan (aggregate by package + target + fixable)
    action_groups = defaultdict(lambda: {"count": 0, "max_sev": 0, "max_eng": 0, "fixed_ver": "", "cves": set(), "max_risk": 0.0})
    for r in active_rows:
        if not r["fixed"]:
            continue
        k = (r["target"], r["package"], r["version"])
        ag = action_groups[k]
        ag["count"] += 1
        ag["max_sev"] = max(ag["max_sev"], SEV_ORDER.get(r["severity"], 0))
        ag["max_eng"] = max(ag["max_eng"], r["engine_count"])
        ag["max_risk"] = max(ag["max_risk"], r["risk"])
        if r["fixed_version"]:
            ag["fixed_ver"] = r["fixed_version"]
        ag["cves"].add(r["id"])

    top_actions = []
    for (tgt, pkg, ver), ag in sorted(
        action_groups.items(),
        key=lambda kv: (-kv[1]["max_eng"], -kv[1]["max_sev"], -kv[1]["count"], -kv[1]["max_risk"]),
    )[:5]:
        top_actions.append({
            "target": tgt,
            "package": pkg,
            "from_ver": ver,
            "to_ver": ag["fixed_ver"] or "最新版",
            "count": ag["count"],
            "max_eng": ag["max_eng"],
            "cves": sorted(ag["cves"])[:3],
        })

    # Summary JSON for Day 2 Diff
    summary = {
        "generated_at": now_tpe(),
        "report_dir": os.path.basename(report_dir),
        "targets": [t["name"] for t in targets],
        "kpis": {
            "target_count": len(targets),
            "active_findings": len(active_rows),
            "high_fixable": len(high_fixable),
            "reboot_required": reboot_count,
            "eol_targets": eol_count,
            "excepted_count": exc_hit_count,
            "consensus_3": consensus_3,
            "consensus_2": consensus_2,
            "single_1": single_1,
        },
        "engine_counts": dict(engine_counts),
        "active_keys": sorted({f"{r['target']}|{r['id']}|{r['package']}" for r in active_rows}),
        "key_meta": {
            f"{r['target']}|{r['id']}|{r['package']}": {
                "target": r["target"],
                "id": r["id"],
                "package": r["package"],
                "severity": r["severity"],
                "fixed": r["fixed"],
                "fixed_version": r["fixed_version"],
            }
            for r in active_rows
        },
    }
    with open(os.path.join(report_dir, "summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)

    # Render standalone 4-layer HTML
    payload = json.dumps({
        "generated_at": summary["generated_at"],
        "kpis": summary["kpis"],
        "engine_counts": summary["engine_counts"],
        "target_cards": target_cards,
        "top_actions": top_actions,
        "blindspots": blindspots,
        # Cap embedded table rows to 3000 highest-priority entries so HTML stays snappy
        "rows": rows[:3000],
        "rows_total": len(rows),
    }, ensure_ascii=False).replace("</", "<\\/")

    html_template = """<!doctype html>
<html lang="zh-Hant">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>弱點掃描決策報告 — Ubuntu Multi-Scanner Pack</title>
<style>
:root {
  --orange:#E95420; --aubergine:#2C001E; --aub2:#5E2750; --aub3:#772953;
  --bg:#F7F7F7; --card:#FFFFFF; --line:#D9D9D9; --text:#111111; --muted:#555555;
  --ok:#0E8420; --warn:#B07A00; --crit:#C7162B;
}
* { box-sizing:border-box; }
body { margin:0; font-family:'Ubuntu','Noto Sans TC',system-ui,-apple-system,'PingFang TC','Microsoft JhengHei',sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }
header { background:var(--aubergine); color:#fff; padding:20px 28px; display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; }
header h1 { margin:0; font-size:20px; font-weight:600; }
.badge-orange { background:var(--orange); color:#fff; padding:4px 12px; border-radius:999px; font-size:12px; font-weight:600; }
main { max-width:1280px; margin:20px auto; padding:0 20px 40px; }
section { background:var(--card); border:1px solid var(--line); border-radius:8px; padding:18px 20px; margin-bottom:18px; }
h2 { margin:0 0 12px; font-size:16px; color:var(--aubergine); border-left:4px solid var(--orange); padding-left:10px; }
.kpis { display:grid; grid-template-columns:repeat(auto-fit,minmax(175px,1fr)); gap:12px; margin-bottom:16px; }
.kpi { background:var(--bg); border:1px solid var(--line); border-radius:6px; padding:12px 14px; }
.kpi .val { font-size:26px; font-weight:700; color:var(--aubergine); }
.kpi.crit .val { color:var(--crit); }
.kpi.warn .val { color:var(--warn); }
.kpi .lbl { font-size:12px; color:var(--muted); }
.cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(260px,1fr)); gap:12px; }
.tcard { border:1px solid var(--line); border-top:4px solid var(--ok); border-radius:6px; padding:12px 14px; background:#fff; }
.tcard.crit { border-top-color:var(--crit); }
.tcard.warn { border-top-color:var(--warn); }
.tcard-top { display:flex; justify-content:space-between; align-items:center; margin-bottom:6px; }
.pill { font-size:11px; padding:2px 8px; border-radius:999px; color:#fff; font-weight:600; }
.pill.crit { background:var(--crit); } .pill.warn { background:var(--warn); } .pill.ok { background:var(--ok); } .pill.eng { background:var(--aub2); } .pill.exc { background:#666; }
.meta { font-size:12px; color:var(--muted); margin:3px 0; }
.action-list { list-style:none; padding:0; margin:0; }
.action-list li { padding:10px 12px; border:1px solid var(--line); border-radius:6px; margin-bottom:8px; display:flex; justify-content:space-between; gap:12px; align-items:center; flex-wrap:wrap; }
.bar-wrap { display:flex; height:22px; border-radius:6px; overflow:hidden; margin:10px 0 6px; border:1px solid var(--line); }
.bar-3 { background:var(--aubergine); } .bar-2 { background:var(--aub3); } .bar-1 { background:#B0B0B0; }
.blindspot { background:#FFF6E5; border-left:4px solid var(--warn); padding:8px 12px; font-size:13px; margin-top:8px; border-radius:4px; }
.controls { display:flex; flex-wrap:wrap; gap:10px; margin-bottom:12px; align-items:center; }
input[type="text"], select { padding:6px 10px; border:1px solid var(--line); border-radius:4px; font-size:13px; }
table { width:100%; border-collapse:collapse; font-size:12.5px; }
th, td { border-bottom:1px solid #EAEAEA; padding:7px 8px; text-align:left; vertical-align:top; }
th { background:#F2F2F2; position:sticky; top:0; }
.mono { font-family:'Ubuntu Mono','SF Mono',monospace; font-size:12px; }
.small { font-size:12px; color:var(--muted); }
</style>
</head>
<body>
<header>
  <div>
    <h1>弱點掃描決策報告｜Ubuntu Multi-Scanner Pack</h1>
    <div style="font-size:12px;opacity:.85;margin-top:4px;">產出時間：<span id="genAt"></span>｜Zero-build 單檔離線報告</div>
  </div>
  <span class="badge-orange">Canonical / Vanilla</span>
</header>
<main>
  <section>
    <h2>第 1 層｜執行摘要與紅綠燈燈號（3 秒看懂全局）</h2>
    <div class="kpis" id="kpiBox"></div>
    <div class="cards" id="targetCards"></div>
  </section>

  <section>
    <h2>第 2 層｜Top 優先行動清單（最划算的修復順序）</h2>
    <ul class="action-list" id="actionList"></ul>
  </section>

  <section>
    <h2>第 3 層｜工具可信度與掃描盲區透明區</h2>
    <div id="consensusBox"></div>
    <div id="blindspotBox"></div>
  </section>

  <section>
    <h2>第 4 層｜執行期證據與明細下鑽區</h2>
    <div style="margin-bottom:14px;padding:10px 12px;background:var(--bg);border-radius:6px;border:1px solid var(--line);">
      <strong>通用核心模組即時搜尋器（lsmod）</strong>：
      <input type="text" id="modSearch" placeholder="輸入任意模組名稱（未來出現任何模組漏洞即可即時查）" style="width:320px;margin-left:8px;">
      <div id="modResult" class="small" style="margin-top:8px;"></div>
    </div>
    <div class="controls">
      <input type="text" id="q" placeholder="搜尋 CVE / 套件 / 說明..." style="width:220px;">
      <select id="fTarget"><option value="">全部主機/映像</option></select>
      <select id="fSev">
        <option value="">全部嚴重度</option>
        <option value="CRITICAL">CRITICAL</option>
        <option value="HIGH">HIGH</option>
        <option value="MEDIUM">MEDIUM</option>
        <option value="LOW">LOW</option>
      </select>
      <select id="fEng">
        <option value="0">全部引擎數</option>
        <option value="2">≥ 2 引擎共報</option>
        <option value="3">3/3 引擎共報</option>
      </select>
      <label class="small"><input type="checkbox" id="fFixed"> 只看有修補（Fixed）</label>
      <label class="small"><input type="checkbox" id="fExc"> 顯示已評估例外</label>
      <span id="rowCount" class="small"></span>
    </div>
    <div style="overflow-x:auto;max-height:560px;overflow-y:auto;">
      <table>
        <thead><tr><th>主機/映像</th><th>CVE / ID</th><th>套件與版本</th><th>修補版</th><th>嚴重度</th><th>引擎共報</th><th>EPSS / Risk</th></tr></thead>
        <tbody id="tbody"></tbody>
      </table>
    </div>
  </section>
</main>
<script>
const DATA = __PAYLOAD__;
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
document.getElementById('genAt').textContent = DATA.generated_at;

const k = DATA.kpis;
document.getElementById('kpiBox').innerHTML = [
  ['受檢主機/映像', k.target_count, ''],
  ['高危且立刻可修補', k.high_fixable, k.high_fixable > 0 ? 'crit' : ''],
  ['待重開機主機', k.reboot_required, k.reboot_required > 0 ? 'warn' : ''],
  ['已 EOL 標的', k.eol_targets, k.eol_targets > 0 ? 'warn' : ''],
  ['3/3 共報高可信度', k.consensus_3, ''],
  ['已評估例外條目', k.excepted_count, ''],
].map(([l,v,cls]) => `<div class="kpi ${cls}"><div class="val">${v}</div><div class="lbl">${esc(l)}</div></div>`).join('');

document.getElementById('targetCards').innerHTML = DATA.target_cards.map(t => `
  <div class="tcard ${t.level}">
    <div class="tcard-top">
      <strong>${esc(t.name)}</strong>
      <span class="pill ${t.level}">${esc(t.label)}</span>
    </div>
    <div class="meta">OS：${esc(t.os_pretty)}｜類型：${esc(t.kind)}</div>
    <div class="meta">執行中核心：<span class="mono">${esc(t.kernel_running)}</span></div>
    <div class="meta">待重開機：${t.reboot_required ? '<strong style="color:#C7162B">是</strong>' : '否'}｜Livepatch：${esc(t.livepatch)}｜模組數：${t.module_count}</div>
    <div class="meta">去重風險：${t.active_total}（有修補 ${t.fixable_total}／高危可修 ${t.high_fixable}）</div>
    <div class="meta">引擎原始命中：Trivy ${t.trivy} / Grype ${t.grype} / OSV ${t.osv}</div>
  </div>`).join('');

document.getElementById('actionList').innerHTML = DATA.top_actions.length
  ? DATA.top_actions.map((a,i) => `<li><div><strong>#${i+1} [${esc(a.target)}]</strong> 升級 <span class="mono">${esc(a.package)}</span> <span class="mono">${esc(a.from_ver)} → ${esc(a.to_ver)}</span><div class="small">涵蓋 ${a.cves.map(esc).join(', ')}</div></div><span class="pill eng">消除 ${a.count} 筆｜最高 ${a.max_eng}/3 共報</span></li>`).join('')
  : '<li>目前沒有偵測到可直接升級修復的項目。</li>';

const tot = Math.max(1, k.consensus_3 + k.consensus_2 + k.single_1);
const p3 = (k.consensus_3 * 100 / tot).toFixed(1), p2 = (k.consensus_2 * 100 / tot).toFixed(1), p1 = (k.single_1 * 100 / tot).toFixed(1);
document.getElementById('consensusBox').innerHTML = `
  <div class="small">引擎原始總命中：Trivy <strong>${DATA.engine_counts.trivy || 0}</strong>｜Grype <strong>${DATA.engine_counts.grype || 0}</strong>｜OSV-Scanner <strong>${DATA.engine_counts.osv || 0}</strong></div>
  <div class="bar-wrap"><div class="bar-3" style="width:${p3}%"></div><div class="bar-2" style="width:${p2}%"></div><div class="bar-1" style="width:${p1}%"></div></div>
  <div class="small">3/3 共報：<strong>${k.consensus_3}</strong> (${p3}%)｜2/3 共報：<strong>${k.consensus_2}</strong> (${p2}%)｜單一工具獨報：<strong>${k.single_1}</strong> (${p1}%)</div>`;
document.getElementById('blindspotBox').innerHTML = DATA.blindspots.map(b => `<div class="blindspot">⚠ ${esc(b)}</div>`).join('');

function renderModSearch() {
  const q = document.getElementById('modSearch').value.trim().toLowerCase();
  const box = document.getElementById('modResult');
  if (!q) { box.textContent = '請輸入模組關鍵字以跨主機檢索（例如：nf_tables、wireguard、ext4 等任意模組名）。'; return; }
  const hits = DATA.target_cards.map(t => [t.name, (t.modules || []).filter(m => m.toLowerCase().includes(q))]).filter(([,ms]) => ms.length);
  box.innerHTML = hits.length ? hits.map(([n,ms]) => `<div><strong>${esc(n)}</strong>：<span class="mono">${ms.map(esc).join(', ')}</span></div>`).join('') : '目前受檢主機中沒有載入符合關鍵字的模組（或為無 lsmod 的容器映像）。';
}
document.getElementById('modSearch').addEventListener('input', renderModSearch);
renderModSearch();

const fT = document.getElementById('fTarget');
DATA.target_cards.forEach(t => { const o = document.createElement('option'); o.value = t.name; o.textContent = t.name; fT.appendChild(o); });

function renderTable() {
  const q = document.getElementById('q').value.trim().toLowerCase();
  const t = fT.value, s = document.getElementById('fSev').value, e = parseInt(document.getElementById('fEng').value, 10);
  const fx = document.getElementById('fFixed').checked, ex = document.getElementById('fExc').checked;
  const list = DATA.rows.filter(r => {
    if (!ex && r.excepted) return false;
    if (t && r.target !== t) return false;
    if (s && r.severity !== s) return false;
    if (e && r.engine_count < e) return false;
    if (fx && !r.fixed) return false;
    if (q && !(r.id + ' ' + r.package + ' ' + r.title + ' ' + r.target).toLowerCase().includes(q)) return false;
    return true;
  });
  document.getElementById('rowCount').textContent = `顯示 ${list.length} 筆（內嵌上限 ${DATA.rows.length}/${DATA.rows_total}）`;
  document.getElementById('tbody').innerHTML = list.slice(0, 500).map(r => `<tr>
    <td>${esc(r.target)}</td>
    <td class="mono">${esc(r.id)} ${r.excepted ? `<span class="pill exc" title="${esc(r.exception_reason)}">例外</span>` : ''}</td>
    <td class="mono">${esc(r.package)} <span class="small">${esc(r.version)}</span></td>
    <td class="mono">${r.fixed ? esc(r.fixed_version || '有修補') : '<span class="small">未修補</span>'}</td>
    <td>${esc(r.severity)}</td>
    <td><span class="pill eng">${r.engine_count}/3</span> <span class="small">${esc(r.engines.join(','))}</span></td>
    <td class="small">${r.epss ? (r.epss*100).toFixed(1)+'%' : '-'} / ${r.risk || '-'}</td>
  </tr>`).join('');
}
['q','fTarget','fSev','fEng','fFixed','fExc'].forEach(id => document.getElementById(id).addEventListener('input', renderTable));
renderTable();
</script>
</body>
</html>"""
    html_doc = html_template.replace("__PAYLOAD__", payload)
    html_path = os.path.join(report_dir, "report.html")
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html_doc)
    print(f"REPORT_OK: {html_path}")
    print(f"CSV_OK: {csv_path}")
    print(f"SUMMARY_OK: active={len(active_rows)} high_fixable={len(high_fixable)} consensus3={consensus_3} excepted={exc_hit_count}")


def cmd_diff(base_summary_path: str, new_summary_path: str, out_dir: str):
    os.makedirs(out_dir, exist_ok=True)
    b = load_json_safe(base_summary_path)
    n = load_json_safe(new_summary_path)
    if not b or not n:
        print("DIFF_ERROR: missing summary.json", file=sys.stderr)
        sys.exit(1)
    bs = set(b.get("active_keys") or [])
    ns = set(n.get("active_keys") or [])
    added = sorted(ns - bs)
    resolved = sorted(bs - ns)
    persisted = sorted(bs & ns)

    csv_path = os.path.join(out_dir, "diff.csv")
    with open(csv_path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["Status", "Target", "CVE/ID", "Package", "Severity", "Fixed"])
        for status, keys, src in (("ADDED", added, n), ("RESOLVED", resolved, b), ("PERSISTED", persisted, n)):
            meta = src.get("key_meta") or {}
            for k in keys:
                m = meta.get(k) or {}
                w.writerow([status, m.get("target", ""), m.get("id", ""), m.get("package", ""), m.get("severity", ""), "yes" if m.get("fixed") else "no"])

    def rows_html(keys, src, label, color):
        meta = src.get("key_meta") or {}
        if not keys:
            return f"<tr><td colspan='5'>無{label}項目</td></tr>"
        out = []
        for k in keys[:300]:
            m = meta.get(k) or {}
            out.append(f"<tr><td><span style='color:{color};font-weight:600'>{label}</span></td><td>{html.escape(m.get('target',''))}</td><td style='font-family:monospace'>{html.escape(m.get('id',''))}</td><td style='font-family:monospace'>{html.escape(m.get('package',''))}</td><td>{html.escape(m.get('severity',''))}</td></tr>")
        return "".join(out)

    html_path = os.path.join(out_dir, "diff.html")
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(f"""<!doctype html><html lang="zh-Hant"><head><meta charset="utf-8"><title>掃描差異報告（Diff）</title>
<style>body{{font-family:'Ubuntu','Noto Sans TC',system-ui,sans-serif;background:#F7F7F7;margin:0;color:#111}}
header{{background:#2C001E;color:#fff;padding:18px 24px}} main{{max-width:1100px;margin:20px auto;padding:0 16px}}
.card{{background:#fff;border:1px solid #D9D9D9;border-radius:8px;padding:16px;margin-bottom:16px}}
.kpis{{display:flex;gap:14px;flex-wrap:wrap}} .kpi{{flex:1;min-width:160px;background:#F7F7F7;border:1px solid #D9D9D9;border-radius:6px;padding:12px}}
.val{{font-size:26px;font-weight:700}} table{{width:100%;border-collapse:collapse;font-size:13px}} th,td{{padding:7px 8px;border-bottom:1px solid #EAEAEA;text-align:left}}</style></head>
<body><header><h1 style="margin:0;font-size:19px">前後掃描差異比較（Day 2 Diff）</h1>
<div style="font-size:12px;opacity:.85">基準：{html.escape(str(b.get('report_dir')))} → 最新：{html.escape(str(n.get('report_dir')))}｜{now_tpe()}</div></header>
<main><div class="card"><div class="kpis">
<div class="kpi"><div class="val" style="color:#C7162B">+{len(added)}</div><div>新增風險（Added）</div></div>
<div class="kpi"><div class="val" style="color:#0E8420">-{len(resolved)}</div><div>已解決（Resolved）</div></div>
<div class="kpi"><div class="val" style="color:#5E2750">{len(persisted)}</div><div>持續存在（Persisted）</div></div>
</div></div>
<div class="card"><h2 style="margin-top:0;font-size:16px">差異明細（最多各顯示前 300 筆，完整請開 diff.csv）</h2>
<table><thead><tr><th>狀態</th><th>主機/映像</th><th>CVE / ID</th><th>套件</th><th>嚴重度</th></tr></thead>
<tbody>{rows_html(added, n, '新增', '#C7162B')}{rows_html(resolved, b, '已解決', '#0E8420')}</tbody></table></div></main></body></html>""")
    print(f"DIFF_OK: added={len(added)} resolved={len(resolved)} persisted={len(persisted)} html={html_path} csv={csv_path}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: report_gen.py report <report_dir> <exceptions.json> | diff <base_summary.json> <new_summary.json> <out_dir>", file=sys.stderr)
        sys.exit(2)
    if sys.argv[1] == "report":
        cmd_report(sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else "")
    elif sys.argv[1] == "diff":
        cmd_diff(sys.argv[2], sys.argv[3], sys.argv[4])
    else:
        print(f"Unknown command: {sys.argv[1]}", file=sys.stderr)
        sys.exit(2)
