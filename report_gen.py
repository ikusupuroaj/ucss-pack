#!/usr/bin/env python3
"""
ucss-pack v0.2.0 — report_gen.py
Pure Python standard-library report & diff generator.
- Zero external dependencies, zero hardcoded CVE IDs or kernel module names.
- Single-file tabbed HTML report (Canonical/Vanilla palette per DESIGN.md).
- SVG donut charts, collapsible per-host cards, plain-language tool comparison,
  balanced embedded findings with pagination, click-to-expand details, and built-in diff.
"""
import csv
import html
import json
import os
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

TZ_TPE = timezone(timedelta(hours=8))
SEV_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NEGLIGIBLE": 0, "UNKNOWN": 0}
KIND_LABEL = {
    "host-collected": "離線採集",
    "local-host": "本機掃描",
    "container-tar": "容器映像 (.tar)",
}


def now_tpe() -> str:
    return datetime.now(TZ_TPE).strftime("%Y-%m-%d %H:%M:%S CST (+0800)")


def norm_id(vid: str) -> str:
    if not vid:
        return ""
    for pfx in ("UBUNTU-", "DEBIAN-", "ALPINE-"):
        if vid.startswith(pfx + "CVE-"):
            return vid[len(pfx):]
    return vid


def norm_sev(s: str) -> str:
    if not s:
        return "UNKNOWN"
    u = s.upper()
    return u if u in SEV_ORDER else "UNKNOWN"


def pick_best_fixed(a: str, b: str) -> str:
    """Keep the lexicographically newer / non-empty single representative version consistently."""
    if not a:
        return b
    if not b:
        return a
    # Prefer version without '~' prerelease/backport suffix when base matches, else larger string
    if "~" in a and "~" not in b:
        return b
    if "~" in b and "~" not in a:
        return a
    return a if a >= b else b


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


def is_exception_match(exc_list: list, target: str, cve_id: str, pkg: str):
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
            "livepatch": "未提供",
            "eol": False,
            "eol_note": "",
            "modules": [],
        }
    return {
        "os_pretty": data.get("os_pretty") or "未知",
        "kernel_running": data.get("kernel_running") or "N/A",
        "reboot_required": bool(data.get("reboot_required")),
        "reboot_pkgs": data.get("reboot_pkgs") or [],
        "livepatch": data.get("livepatch") or "未提供",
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
            fixed_ver = (v.get("FixedVersion") or "").split(",")[0].strip()
            sev = norm_sev(v.get("Severity") or "")
            title = (v.get("Title") or v.get("Description") or "").strip()[:260]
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
                "title": title,
            })
            rec["engines"].add("trivy")
            rec["ecos"].add(res.get("Type") or "os")
            if fixed_ver:
                rec["fixed"] = True
                rec["fixed_version"] = pick_best_fixed(rec["fixed_version"], fixed_ver)
            if not rec["title"] and title:
                rec["title"] = title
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
        for rv in m.get("relatedVulnerabilities") or []:
            rvid = rv.get("id") or ""
            if rvid.startswith("CVE-") and not cid.startswith("CVE-"):
                cid = rvid
                break
        pkg = a.get("name") or ""
        ver = a.get("version") or ""
        fix_obj = v.get("fix") or {}
        is_fixed = fix_obj.get("state") == "fixed"
        versions = [str(x) for x in (fix_obj.get("versions") or []) if x]
        fixed_ver = versions[0] if (is_fixed and versions) else ""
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
        title = (v.get("description") or "").strip()[:260]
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
            "title": title,
        })
        rec["engines"].add("grype")
        rec["ecos"].add(a.get("type") or "pkg")
        rec["epss"] = max(rec["epss"], epss_val)
        rec["risk"] = max(rec["risk"], risk_val)
        if not rec["title"] and title:
            rec["title"] = title
        if is_fixed:
            rec["fixed"] = True
            if fixed_ver:
                rec["fixed_version"] = pick_best_fixed(rec["fixed_version"], fixed_ver)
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
                        title = str(v.get("summary")).strip()[:260]
                    for aff in v.get("affected") or []:
                        for rng in aff.get("ranges") or []:
                            for ev in rng.get("events") or []:
                                if "fixed" in ev and ev["fixed"]:
                                    fixed_vers.append(str(ev["fixed"]))
                is_fixed = len(fixed_vers) > 0
                fixed_ver = sorted(set(fixed_vers))[0] if is_fixed else ""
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
                if not rec["title"] and title:
                    rec["title"] = title
                if is_fixed:
                    rec["fixed"] = True
                    if fixed_ver:
                        rec["fixed_version"] = pick_best_fixed(rec["fixed_version"], fixed_ver)
                if SEV_ORDER.get(sev, 0) > SEV_ORDER.get(rec["severity"], 0):
                    rec["severity"] = sev
    raw_totals[(target, "osv")] = total_groups
    engine_counts["osv"] += total_groups


def build_balanced_embed(rows: list, max_rows: int = 3000) -> list:
    """Include ALL fixable rows first, then fill remaining quota round-robin across targets."""
    fixable = [r for r in rows if r["fixed"]]
    unfixable = [r for r in rows if not r["fixed"]]
    if len(fixable) >= max_rows:
        return fixable[:max_rows]
    selected = list(fixable)
    rem = max_rows - len(selected)
    by_tgt = defaultdict(list)
    for r in unfixable:
        by_tgt[r["target"]].append(r)
    tgts = sorted(by_tgt.keys())
    idx = 0
    while rem > 0 and tgts:
        next_tgts = []
        for t in tgts:
            if idx < len(by_tgt[t]) and rem > 0:
                selected.append(by_tgt[t][idx])
                rem -= 1
                if idx + 1 < len(by_tgt[t]):
                    next_tgts.append(t)
        tgts = next_tgts
        idx += 1
    selected.sort(key=lambda r: (
        1 if r["excepted"] else 0,
        -(1 if r["fixed"] else 0),
        -r["engine_count"],
        -SEV_ORDER.get(r["severity"], 0),
        -r["risk"],
        r["target"],
        r["id"],
    ))
    return selected


def build_inline_diff(prev_summary_path: str, cur_summary: dict):
    if not prev_summary_path or not os.path.exists(prev_summary_path):
        return None
    prev = load_json_safe(prev_summary_path)
    if not prev:
        return None
    bs = set(prev.get("active_keys") or [])
    ns = set(cur_summary.get("active_keys") or [])
    added_keys = sorted(ns - bs)
    resolved_keys = sorted(bs - ns)
    persisted_count = len(bs & ns)
    pmeta = prev.get("key_meta") or {}
    nmeta = cur_summary.get("key_meta") or {}
    return {
        "base_dir": prev.get("report_dir") or os.path.basename(os.path.dirname(prev_summary_path)),
        "base_time": prev.get("generated_at") or "",
        "cur_dir": cur_summary.get("report_dir") or "",
        "added_count": len(added_keys),
        "resolved_count": len(resolved_keys),
        "persisted_count": persisted_count,
        "added_sample": [nmeta.get(k) or {"id": k} for k in added_keys[:200]],
        "resolved_sample": [pmeta.get(k) or {"id": k} for k in resolved_keys[:200]],
    }


def cmd_report(report_dir: str, exceptions_path: str, prev_summary_path: str = ""):
    raw_dir = os.path.join(report_dir, "raw")
    targets = load_json_safe(os.path.join(report_dir, "targets.json")) or []
    exc_list = load_exceptions(exceptions_path)

    findings = {}
    engine_counts = Counter()
    raw_totals = {}
    runtimes = {}

    for t in targets:
        name = t["name"]
        runtimes[name] = parse_runtime(os.path.join(raw_dir, f"{name}-runtime.json"))
        runtimes[name]["kind"] = t.get("kind") or "host-collected"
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

    # Full CSV export (never truncated)
    csv_path = os.path.join(report_dir, "findings.csv")
    with open(csv_path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["Target", "CVE/ID", "Package", "Installed", "Fixed", "FixedVersion", "Severity", "EngineCount", "Engines", "EPSS", "Risk", "Excepted", "ExceptionReason"])
        for r in rows:
            w.writerow([
                r["target"], r["id"], r["package"], r["version"],
                "yes" if r["fixed"] else "no", r["fixed_version"], r["severity"],
                r["engine_count"], ",".join(r["engines"]), f"{r['epss']:.4f}", f"{r['risk']:.2f}",
                "yes" if r["excepted"] else "no", r["exception_reason"],
            ])

    active_rows = [r for r in rows if not r["excepted"]]
    sev_counts = Counter(r["severity"] for r in active_rows)
    fixable_all = sum(1 for r in active_rows if r["fixed"])
    unfixable_all = len(active_rows) - fixable_all
    high_fixable = [r for r in active_rows if r["fixed"] and r["severity"] in ("CRITICAL", "HIGH")]
    consensus_3 = sum(1 for r in active_rows if r["engine_count"] >= 3)
    consensus_2 = sum(1 for r in active_rows if r["engine_count"] == 2)
    single_1 = sum(1 for r in active_rows if r["engine_count"] == 1)

    target_cards = []
    blindspots = []
    reboot_count = 0
    eol_count = 0
    host_health = Counter()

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
        # Flag any engine reporting 0 when another engine found vulnerabilities
        other_max = max(t_grype, t_osv, t_trivy)
        if other_max > 0:
            zero_engines = []
            if t_trivy == 0:
                zero_engines.append("Trivy")
            if t_grype == 0:
                zero_engines.append("Grype")
            if t_osv == 0:
                zero_engines.append("OSV-Scanner")
            if zero_engines:
                reason = "（可能已過標準支援期或該生態系資料庫尚未涵蓋）" if rt["eol"] else "（建議搭配其他工具結果一起判讀）"
                blindspots.append(f"{name}：{', '.join(zero_engines)} 回報 0 筆，但其他工具找到最多 {other_max} 筆{reason}")

        if t_hi_fix > 0:
            level, label = "crit", "建議優先修補"
            host_health["crit"] += 1
        elif rt["reboot_required"] or rt["eol"]:
            level, label = "warn", "需排程處理"
            host_health["warn"] += 1
        else:
            level, label = "ok", "狀態穩定"
            host_health["ok"] += 1

        t_sevs = Counter(r["severity"] for r in t_rows)
        target_cards.append({
            "name": name,
            "kind_label": KIND_LABEL.get(rt["kind"], rt["kind"]),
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
            "sev_critical": t_sevs.get("CRITICAL", 0),
            "sev_high": t_sevs.get("HIGH", 0),
            "trivy": t_trivy,
            "grype": t_grype,
            "osv": t_osv,
            "module_count": len(rt["modules"]),
            "modules": rt["modules"],
        })

    # Top priority actions — balanced across hosts (pick #1 per host first, then fill up to 6)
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
            ag["fixed_ver"] = pick_best_fixed(ag["fixed_ver"], r["fixed_version"])
        ag["cves"].add(r["id"])

    sorted_actions = sorted(
        action_groups.items(),
        key=lambda kv: (-kv[1]["max_eng"], -kv[1]["max_sev"], -kv[1]["count"], -kv[1]["max_risk"]),
    )
    top_actions = []
    seen_targets = set()
    used_keys = set()
    for k, ag in sorted_actions:
        if k[0] not in seen_targets:
            seen_targets.add(k[0])
            used_keys.add(k)
            top_actions.append({
                "target": k[0], "package": k[1], "from_ver": k[2],
                "to_ver": ag["fixed_ver"] or "最新版", "count": ag["count"],
                "max_eng": ag["max_eng"], "cves": sorted(ag["cves"])[:3],
            })
        if len(top_actions) >= 6:
            break
    if len(top_actions) < 6:
        for k, ag in sorted_actions:
            if k in used_keys:
                continue
            top_actions.append({
                "target": k[0], "package": k[1], "from_ver": k[2],
                "to_ver": ag["fixed_ver"] or "最新版", "count": ag["count"],
                "max_eng": ag["max_eng"], "cves": sorted(ag["cves"])[:3],
            })
            if len(top_actions) >= 6:
                break

    summary = {
        "generated_at": now_tpe(),
        "report_dir": os.path.basename(report_dir),
        "targets": [t["name"] for t in targets],
        "kpis": {
            "target_count": len(targets),
            "active_findings": len(active_rows),
            "fixable_total": fixable_all,
            "unfixable_total": unfixable_all,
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
                "target": r["target"], "id": r["id"], "package": r["package"],
                "severity": r["severity"], "fixed": r["fixed"], "fixed_version": r["fixed_version"],
            }
            for r in active_rows
        },
    }
    with open(os.path.join(report_dir, "summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)

    inline_diff = build_inline_diff(prev_summary_path, summary)
    embedded_rows = build_balanced_embed(rows, max_rows=3000)

    payload = json.dumps({
        "generated_at": summary["generated_at"],
        "report_dir": summary["report_dir"],
        "kpis": summary["kpis"],
        "sev_counts": dict(sev_counts),
        "host_health": dict(host_health),
        "engine_counts": summary["engine_counts"],
        "target_cards": target_cards,
        "top_actions": top_actions,
        "blindspots": blindspots,
        "diff": inline_diff,
        "rows": embedded_rows,
        "rows_total": len(rows),
    }, ensure_ascii=False).replace("</", "<\\/")

    html_template = """<!doctype html>
<html lang="zh-Hant">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>弱點掃描報告 — ucss-pack</title>
<style>
:root {
  --orange:#E95420; --aub:#2C001E; --aub2:#5E2750; --aub3:#772953;
  --bg:#F5F5F5; --card:#FFFFFF; --line:#DEDEDE; --text:#1A1A1A; --muted:#5A5A5A;
  --ok:#0E8420; --warn:#B07A00; --crit:#C7162B; --low:#0066CC;
}
* { box-sizing:border-box; }
body { margin:0; font-family:'Ubuntu','Noto Sans TC',system-ui,-apple-system,'PingFang TC','Microsoft JhengHei',sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }
header { background:var(--aub); color:#fff; padding:18px 24px 0; }
.head-top { max-width:1280px; margin:0 auto; display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px; padding-bottom:14px; }
.head-top h1 { margin:0; font-size:20px; font-weight:600; }
.head-sub { font-size:12px; opacity:.82; margin-top:2px; }
.badge-ver { background:var(--orange); color:#fff; padding:3px 10px; border-radius:999px; font-size:11.5px; font-weight:600; }
nav.tabs { max-width:1280px; margin:0 auto; display:flex; gap:4px; overflow-x:auto; }
nav.tabs button { background:transparent; color:#E8DCE3; border:0; border-bottom:3px solid transparent; padding:10px 16px; font-size:13.5px; cursor:pointer; white-space:nowrap; font-family:inherit; }
nav.tabs button:hover { color:#fff; background:rgba(255,255,255,.06); }
nav.tabs button.active { color:#fff; border-bottom-color:var(--orange); font-weight:600; background:rgba(255,255,255,.09); border-radius:6px 6px 0 0; }
main { max-width:1280px; margin:20px auto; padding:0 18px 48px; }
.panel { display:none; }
.panel.active { display:block; }
.card { background:var(--card); border:1px solid var(--line); border-radius:8px; padding:18px 20px; margin-bottom:16px; }
h2 { margin:0 0 12px; font-size:16px; color:var(--aub); border-left:4px solid var(--orange); padding-left:10px; }
.kpis { display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px; margin-bottom:16px; }
.kpi { background:var(--bg); border:1px solid var(--line); border-radius:6px; padding:12px 14px; }
.kpi .val { font-size:26px; font-weight:700; color:var(--aub); line-height:1.15; }
.kpi.crit .val { color:var(--crit); }
.kpi.warn .val { color:var(--warn); }
.kpi.ok .val { color:var(--ok); }
.kpi .lbl { font-size:12px; color:var(--muted); margin-top:4px; }
.charts { display:grid; grid-template-columns:repeat(auto-fit,minmax(260px,1fr)); gap:16px; }
.chart-box { border:1px solid var(--line); border-radius:8px; padding:14px; display:flex; align-items:center; gap:16px; background:#fff; }
.chart-legend { font-size:12.5px; line-height:1.7; }
.dot { display:inline-block; width:10px; height:10px; border-radius:50%; margin-right:6px; vertical-align:middle; }
.action-list { list-style:none; padding:0; margin:0; }
.action-list li { padding:10px 12px; border:1px solid var(--line); border-radius:6px; margin-bottom:8px; display:flex; justify-content:space-between; gap:12px; align-items:center; flex-wrap:wrap; }
.host-acc { border:1px solid var(--line); border-left:4px solid var(--ok); border-radius:6px; margin-bottom:10px; background:#fff; overflow:hidden; }
.host-acc.crit { border-left-color:var(--crit); }
.host-acc.warn { border-left-color:var(--warn); }
.host-acc summary { list-style:none; padding:12px 16px; cursor:pointer; display:flex; justify-content:space-between; align-items:center; gap:12px; flex-wrap:wrap; }
.host-acc summary::-webkit-details-marker { display:none; }
.host-acc summary:hover { background:#FAFAFA; }
.host-body { padding:12px 16px 16px; border-top:1px solid #EFEFEF; background:#FCFCFC; display:grid; grid-template-columns:repeat(auto-fit,minmax(210px,1fr)); gap:10px; font-size:13px; }
.kv b { color:var(--muted); font-weight:500; font-size:11.5px; display:block; }
.pill { display:inline-block; font-size:11px; padding:2px 8px; border-radius:999px; color:#fff; font-weight:600; white-space:nowrap; }
.pill.crit { background:var(--crit); } .pill.warn { background:var(--warn); } .pill.ok { background:var(--ok); }
.pill.eol { background:#5E2750; } .pill.eng { background:var(--aub2); } .pill.exc { background:#666; }
.sev { display:inline-block; font-size:11px; padding:2px 7px; border-radius:4px; font-weight:600; white-space:nowrap; }
.sev.CRITICAL { background:#FDE8EA; color:#9E1122; } .sev.HIGH { background:#FFF0E5; color:#B33A0B; }
.sev.MEDIUM { background:#FFF8DC; color:#8A6200; } .sev.LOW { background:#E6F2FF; color:#0052A3; }
.sev.NEGLIGIBLE, .sev.UNKNOWN { background:#EEEEEE; color:#555; }
.bar-wrap { display:flex; height:24px; border-radius:6px; overflow:hidden; margin:10px 0 8px; border:1px solid var(--line); }
.bar-3 { background:var(--aub); min-width:4px; } .bar-2 { background:var(--aub3); min-width:4px; } .bar-1 { background:#B8B8B8; }
.note-box { background:#FFF6E5; border-left:4px solid var(--warn); padding:9px 12px; font-size:13px; margin-top:8px; border-radius:4px; }
.explain-box { background:#F3EDF1; border-left:4px solid var(--aub3); padding:10px 14px; font-size:13.5px; margin-bottom:14px; border-radius:4px; }
.controls { display:flex; flex-wrap:wrap; gap:8px; margin-bottom:12px; align-items:center; }
input[type="text"], select { padding:6px 10px; border:1px solid var(--line); border-radius:4px; font-size:13px; font-family:inherit; }
.row-count { margin-left:auto; font-size:12px; color:var(--muted); }
table { width:100%; border-collapse:collapse; font-size:12.5px; table-layout:fixed; }
th, td { border-bottom:1px solid #EAEAEA; padding:8px 8px; text-align:left; vertical-align:top; }
th { background:#F2F2F2; position:sticky; top:0; z-index:1; font-weight:600; }
tr.data-row { cursor:pointer; }
tr.data-row:hover { background:#FAF6F8; }
tr.detail-row td { background:#F9F9F9; font-size:12.5px; color:#333; padding:10px 14px; }
.nowrap { white-space:nowrap; }
.wrap-any { overflow-wrap:anywhere; word-break:break-word; }
.mono { font-family:'Ubuntu Mono','SF Mono',monospace; font-size:12px; }
.small { font-size:12px; color:var(--muted); }
.pager { display:flex; gap:8px; align-items:center; justify-content:flex-end; margin-top:12px; font-size:12.5px; }
.pager button { padding:5px 12px; border:1px solid var(--line); background:#fff; border-radius:4px; cursor:pointer; font-family:inherit; }
.pager button:disabled { opacity:.45; cursor:default; }
.btn-link { background:none; border:1px solid var(--line); border-radius:4px; padding:4px 10px; font-size:12px; cursor:pointer; }
</style>
</head>
<body>
<header>
  <div class="head-top">
    <div>
      <h1>弱點掃描報告｜ucss-pack</h1>
      <div class="head-sub">報告目錄：<span id="repDir"></span>｜產出時間：<span id="genAt"></span></div>
    </div>
    <span class="badge-ver">v0.2.0 單檔離線版</span>
  </div>
  <nav class="tabs" id="tabNav">
    <button data-tab="overview" class="active">總覽</button>
    <button data-tab="hosts">主機清單</button>
    <button data-tab="tools">工具比較</button>
    <button data-tab="details">核心與漏洞明細</button>
    <button data-tab="diff">與上次比較</button>
  </nav>
</header>
<main>
  <!-- Tab 1: Overview -->
  <section class="panel active" id="tab-overview">
    <div class="card">
      <h2>整體概況</h2>
      <div class="kpis" id="kpiBox"></div>
      <div class="charts" id="chartsBox"></div>
    </div>
    <div class="card">
      <h2>優先處理建議（依多工具共報與可修補數排序）</h2>
      <ul class="action-list" id="actionList"></ul>
    </div>
  </section>

  <!-- Tab 2: Hosts -->
  <section class="panel" id="tab-hosts">
    <div class="card">
      <h2>受檢主機與映像清單</h2>
      <div class="controls">
        <input type="text" id="hSearch" placeholder="搜尋主機名稱或作業系統..." style="min-width:240px;">
        <select id="hLevel">
          <option value="">全部狀態</option>
          <option value="crit">建議優先修補</option>
          <option value="warn">需排程處理</option>
          <option value="ok">狀態穩定</option>
        </select>
        <button class="btn-link" id="hExpandAll">全部展開</button>
        <button class="btn-link" id="hCollapseAll">全部收合</button>
        <span class="row-count" id="hCount"></span>
      </div>
      <div id="hostList"></div>
    </div>
  </section>

  <!-- Tab 3: Tool Comparison -->
  <section class="panel" id="tab-tools">
    <div class="card">
      <h2>這三套工具掃出來差在哪？</h2>
      <div class="explain-box">
        不同工具使用的漏洞資料庫與判讀標準不一樣，有時候 A 工具報 0 筆、B 工具卻找到上百筆。
        把三套工具放在一起對照，可以快速抓出兩件事：<strong>① 大家都同意的漏洞（最值得先修）</strong>、<strong>② 單一工具漏報的主機（避免誤以為沒事）</strong>。
      </div>
      <div id="consensusBox"></div>
    </div>
    <div class="card">
      <h2>可能漏報的主機提醒</h2>
      <div id="blindspotBox"></div>
    </div>
  </section>

  <!-- Tab 4: Runtime & Vulnerability Details -->
  <section class="panel" id="tab-details">
    <div class="card">
      <h2>核心模組查詢（lsmod）</h2>
      <div class="controls" style="margin-bottom:6px;">
        <input type="text" id="modSearch" placeholder="輸入模組名稱（如 ext4、nf_tables）" style="flex:1;min-width:260px;max-width:460px;">
      </div>
      <div id="modResult" class="small"></div>
    </div>
    <div class="card">
      <h2>漏洞明細（點擊任一列可展開說明）</h2>
      <div class="controls">
        <input type="text" id="q" placeholder="搜尋 CVE、套件或說明..." style="min-width:210px;">
        <select id="fTarget"><option value="">全部主機</option></select>
        <select id="fSev">
          <option value="">全部嚴重度</option>
          <option value="CRITICAL">CRITICAL</option>
          <option value="HIGH">HIGH</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="LOW">LOW</option>
        </select>
        <select id="fEng">
          <option value="0">全部工具數</option>
          <option value="2">2 套以上共報</option>
          <option value="3">3 套都報</option>
        </select>
        <label class="small"><input type="checkbox" id="fFixed"> 只看可修補</label>
        <label class="small"><input type="checkbox" id="fExc"> 顯示已接受例外</label>
        <span class="row-count" id="rowCount"></span>
      </div>
      <div style="overflow-x:auto;">
        <table>
          <colgroup>
            <col style="width:12%">
            <col style="width:17%">
            <col style="width:22%">
            <col style="width:18%">
            <col style="width:10%">
            <col style="width:11%">
            <col style="width:10%">
          </colgroup>
          <thead>
            <tr>
              <th>主機</th>
              <th>CVE / 編號</th>
              <th>套件與目前版本</th>
              <th>修補版本</th>
              <th>嚴重度</th>
              <th>工具回報</th>
              <th title="EPSS 為 30 天內被利用機率，Risk 為 Grype 綜合風險分數">EPSS / Risk</th>
            </tr>
          </thead>
          <tbody id="tbody"></tbody>
        </table>
      </div>
      <div class="pager">
        <button id="prevPage">上一頁</button>
        <span id="pageInfo"></span>
        <button id="nextPage">下一頁</button>
      </div>
    </div>
  </section>

  <!-- Tab 5: Diff -->
  <section class="panel" id="tab-diff">
    <div class="card">
      <h2>與上一次掃描比較</h2>
      <div id="diffBox"></div>
    </div>
  </section>
</main>
<script>
const DATA = __PAYLOAD__;
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
document.getElementById('genAt').textContent = DATA.generated_at;
document.getElementById('repDir').textContent = DATA.report_dir;

// Tabs
document.querySelectorAll('#tabNav button').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('#tabNav button').forEach(b => b.classList.remove('active'));
    document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
    btn.classList.add('active');
    document.getElementById('tab-' + btn.dataset.tab).classList.add('active');
  });
});

// Helper: SVG Donut Chart
function donutCard(title, segments) {
  const total = segments.reduce((a, s) => a + s.value, 0) || 1;
  const r = 42, c = 2 * Math.PI * r;
  let offset = 0;
  const arcs = segments.filter(s => s.value > 0).map(s => {
    const len = (s.value / total) * c;
    const svg = `<circle cx="56" cy="56" r="${r}" fill="none" stroke="${s.color}" stroke-width="18" stroke-dasharray="${len} ${c}" stroke-dashoffset="${-offset}"/>`;
    offset += len;
    return svg;
  }).join('');
  const legend = segments.map(s => {
    const pct = ((s.value / total) * 100).toFixed(1);
    return `<div><span class="dot" style="background:${s.color}"></span>${esc(s.label)}：<strong>${s.value}</strong>（${pct}%）</div>`;
  }).join('');
  return `<div class="chart-box">
    <svg width="112" height="112" viewBox="0 0 112 112" style="flex-shrink:0;transform:rotate(-90deg)">
      <circle cx="56" cy="56" r="${r}" fill="none" stroke="#EAEAEA" stroke-width="18"/>
      ${arcs}
    </svg>
    <div class="chart-legend"><div style="font-weight:600;margin-bottom:4px;color:#2C001E">${esc(title)}</div>${legend}</div>
  </div>`;
}

// Tab 1: Overview
const k = DATA.kpis;
document.getElementById('kpiBox').innerHTML = [
  ['受檢主機／映像', k.target_count, ''],
  ['高危且可修補', k.high_fixable, k.high_fixable > 0 ? 'crit' : 'ok'],
  ['需要重開機', k.reboot_required, k.reboot_required > 0 ? 'warn' : ''],
  ['已過標準支援（EOL）', k.eol_targets, k.eol_targets > 0 ? 'warn' : ''],
  ['三套工具都報', k.consensus_3, ''],
  ['已接受例外', k.excepted_count, ''],
].map(([l,v,cls]) => `<div class="kpi ${cls}"><div class="val">${v}</div><div class="lbl">${esc(l)}</div></div>`).join('');

const sc = DATA.sev_counts || {};
const hh = DATA.host_health || {};
document.getElementById('chartsBox').innerHTML = [
  donutCard('主機狀態比例', [
    { label: '建議優先修補', value: hh.crit || 0, color: '#C7162B' },
    { label: '需排程處理', value: hh.warn || 0, color: '#D49A00' },
    { label: '狀態穩定', value: hh.ok || 0, color: '#0E8420' },
  ]),
  donutCard('漏洞嚴重度分布', [
    { label: 'CRITICAL', value: sc.CRITICAL || 0, color: '#C7162B' },
    { label: 'HIGH', value: sc.HIGH || 0, color: '#E95420' },
    { label: 'MEDIUM', value: sc.MEDIUM || 0, color: '#D49A00' },
    { label: 'LOW / 其他', value: (sc.LOW || 0) + (sc.NEGLIGIBLE || 0) + (sc.UNKNOWN || 0), color: '#8C8C8C' },
  ]),
  donutCard('修補可行性', [
    { label: '已有修補版', value: k.fixable_total || 0, color: '#0E8420' },
    { label: '暫無修補版', value: k.unfixable_total || 0, color: '#9E9E9E' },
  ]),
].join('');

document.getElementById('actionList').innerHTML = DATA.top_actions.length
  ? DATA.top_actions.map((a,i) => `<li>
      <div><strong>#${i+1} ${esc(a.target)}</strong> — 升級 <span class="mono">${esc(a.package)}</span> <span class="mono">${esc(a.from_ver)} → ${esc(a.to_ver)}</span>
      <div class="small">涵蓋 ${a.cves.map(esc).join('、')}${a.count > a.cves.length ? `…等 ${a.count} 筆` : ''}</div></div>
      <span class="pill eng">可解 ${a.count} 筆｜最高 ${a.max_eng}/3 工具</span>
    </li>`).join('')
  : '<li>目前沒有偵測到可直接升級修復的項目。</li>';

// Tab 2: Hosts (collapsible)
function renderHosts() {
  const q = document.getElementById('hSearch').value.trim().toLowerCase();
  const lv = document.getElementById('hLevel').value;
  const list = DATA.target_cards.filter(t => {
    if (lv && t.level !== lv) return false;
    if (q && !(t.name + ' ' + t.os_pretty + ' ' + t.kernel_running).toLowerCase().includes(q)) return false;
    return true;
  });
  document.getElementById('hCount').textContent = `顯示 ${list.length} / ${DATA.target_cards.length} 台`;
  document.getElementById('hostList').innerHTML = list.map((t, idx) => `
    <details class="host-acc ${t.level}" ${list.length <= 4 && idx === 0 ? 'open' : ''}>
      <summary>
        <div>
          <strong>${esc(t.name)}</strong>
          <span class="small" style="margin-left:8px;">${esc(t.os_pretty)}</span>
          ${t.eol ? '<span class="pill eol" style="margin-left:6px;">已過支援 EOL</span>' : ''}
          ${t.reboot_required ? '<span class="pill warn" style="margin-left:6px;">待重開機</span>' : ''}
        </div>
        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
          <span class="small">高危可修 <strong>${t.high_fixable}</strong>／總風險 ${t.active_total}</span>
          <span class="pill ${t.level}">${esc(t.label)}</span>
        </div>
      </summary>
      <div class="host-body">
        <div class="kv"><b>採集方式</b>${esc(t.kind_label)}</div>
        <div class="kv"><b>執行中核心</b><span class="mono">${esc(t.kernel_running)}</span></div>
        <div class="kv"><b>待重開機</b>${t.reboot_required ? '<strong style="color:#C7162B">是</strong>' : '否'}</div>
        <div class="kv"><b>Livepatch</b>${esc(t.livepatch)}</div>
        <div class="kv"><b>已載入模組數</b>${t.module_count}</div>
        <div class="kv"><b>有修補／總數</b>${t.fixable_total} / ${t.active_total}</div>
        <div class="kv"><b>各工具原始筆數</b>Trivy ${t.trivy}｜Grype ${t.grype}｜OSV ${t.osv}</div>
        ${t.eol_note ? `<div class="kv" style="grid-column:1/-1;"><b>支援狀態備註</b>${esc(t.eol_note)}</div>` : ''}
      </div>
    </details>`).join('');
}
document.getElementById('hSearch').addEventListener('input', renderHosts);
document.getElementById('hLevel').addEventListener('input', renderHosts);
document.getElementById('hExpandAll').addEventListener('click', () => document.querySelectorAll('#hostList details').forEach(d => d.open = true));
document.getElementById('hCollapseAll').addEventListener('click', () => document.querySelectorAll('#hostList details').forEach(d => d.open = false));
renderHosts();

// Tab 3: Tool comparison
const tot = Math.max(1, k.consensus_3 + k.consensus_2 + k.single_1);
const p3 = (k.consensus_3 * 100 / tot).toFixed(1), p2 = (k.consensus_2 * 100 / tot).toFixed(1), p1 = (k.single_1 * 100 / tot).toFixed(1);
document.getElementById('consensusBox').innerHTML = `
  <div class="small">各工具原始總筆數：Trivy <strong>${DATA.engine_counts.trivy || 0}</strong>｜Grype <strong>${DATA.engine_counts.grype || 0}</strong>｜OSV-Scanner <strong>${DATA.engine_counts.osv || 0}</strong></div>
  <div class="bar-wrap"><div class="bar-3" style="width:${p3}%"></div><div class="bar-2" style="width:${p2}%"></div><div class="bar-1" style="width:${p1}%"></div></div>
  <div class="small" style="display:flex;gap:16px;flex-wrap:wrap;">
    <span><span class="dot" style="background:#2C001E"></span>3 套都報：<strong>${k.consensus_3}</strong>（${p3}%）</span>
    <span><span class="dot" style="background:#772953"></span>2 套共報：<strong>${k.consensus_2}</strong>（${p2}%）</span>
    <span><span class="dot" style="background:#B8B8B8"></span>只有 1 套報：<strong>${k.single_1}</strong>（${p1}%）</span>
  </div>`;
document.getElementById('blindspotBox').innerHTML = DATA.blindspots.length
  ? DATA.blindspots.map(b => `<div class="note-box">⚠ ${esc(b)}</div>`).join('')
  : '<div class="small">目前沒有偵測到單一工具回報 0 筆的明顯落差。</div>';

// Tab 4: Module search
function renderModSearch() {
  const q = document.getElementById('modSearch').value.trim().toLowerCase();
  const box = document.getElementById('modResult');
  if (!q) { box.textContent = '輸入關鍵字即可查出哪些主機有載入該核心模組。'; return; }
  const hits = DATA.target_cards.map(t => [t.name, (t.modules || []).filter(m => m.toLowerCase().includes(q))]).filter(([,ms]) => ms.length);
  box.innerHTML = hits.length
    ? hits.map(([n,ms]) => `<div><strong>${esc(n)}</strong>：<span class="mono">${ms.map(esc).join(', ')}</span></div>`).join('')
    : '沒有主機載入符合這個關鍵字的模組（容器映像預設不含 lsmod 清單）。';
}
document.getElementById('modSearch').addEventListener('input', renderModSearch);
renderModSearch();

// Tab 4: Vulnerability table with pagination & click-to-expand
const fT = document.getElementById('fTarget');
DATA.target_cards.forEach(t => { const o = document.createElement('option'); o.value = t.name; o.textContent = t.name; fT.appendChild(o); });
let page = 1;
const PAGE_SIZE = 50;
let filtered = [];

function renderTable() {
  const q = document.getElementById('q').value.trim().toLowerCase();
  const t = fT.value, s = document.getElementById('fSev').value, e = parseInt(document.getElementById('fEng').value, 10);
  const fx = document.getElementById('fFixed').checked, ex = document.getElementById('fExc').checked;
  filtered = DATA.rows.filter(r => {
    if (!ex && r.excepted) return false;
    if (t && r.target !== t) return false;
    if (s && r.severity !== s) return false;
    if (e && r.engine_count < e) return false;
    if (fx && !r.fixed) return false;
    if (q && !(r.id + ' ' + r.package + ' ' + r.title + ' ' + r.target).toLowerCase().includes(q)) return false;
    return true;
  });
  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  if (page > totalPages) page = totalPages;
  const start = (page - 1) * PAGE_SIZE;
  const slice = filtered.slice(start, start + PAGE_SIZE);
  document.getElementById('rowCount').textContent = `符合 ${filtered.length} 筆（內嵌 ${DATA.rows.length}／全部 ${DATA.rows_total} 筆，完整明細見 findings.csv）`;
  document.getElementById('pageInfo').textContent = `第 ${page} / ${totalPages} 頁`;
  document.getElementById('prevPage').disabled = page <= 1;
  document.getElementById('nextPage').disabled = page >= totalPages;

  const tb = document.getElementById('tbody');
  tb.innerHTML = slice.map((r, i) => `
    <tr class="data-row" data-idx="${start + i}">
      <td class="nowrap">${esc(r.target)}</td>
      <td class="mono nowrap">${esc(r.id)} ${r.excepted ? '<span class="pill exc">例外</span>' : ''}</td>
      <td class="mono wrap-any">${esc(r.package)}<br><span class="small">${esc(r.version)}</span></td>
      <td class="mono wrap-any">${r.fixed ? esc(r.fixed_version || '有修補版') : '<span class="small">暫無</span>'}</td>
      <td><span class="sev ${esc(r.severity)}">${esc(r.severity)}</span></td>
      <td class="nowrap"><span class="pill eng">${r.engine_count}/3</span> <span class="small">${esc(r.engines.join(','))}</span></td>
      <td class="small nowrap">${r.epss ? (r.epss*100).toFixed(2)+'%' : '-'} / ${r.risk ? r.risk.toFixed(2) : '-'}</td>
    </tr>
    <tr class="detail-row" id="det-${start+i}" style="display:none;"><td colspan="7">
      <strong>說明：</strong>${esc(r.title || '無摘要說明。')}
      ${r.excepted ? `<div style="margin-top:4px;"><strong>例外理由：</strong>${esc(r.exception_reason)} ${r.exception_expires ? `（到期：${esc(r.exception_expires)}）` : ''}</div>` : ''}
    </td></tr>`).join('');
  tb.querySelectorAll('tr.data-row').forEach(tr => {
    tr.addEventListener('click', () => {
      const det = document.getElementById('det-' + tr.dataset.idx);
      det.style.display = det.style.display === 'none' ? '' : 'none';
    });
  });
}
['q','fTarget','fSev','fEng','fFixed','fExc'].forEach(id => document.getElementById(id).addEventListener('input', () => { page = 1; renderTable(); }));
document.getElementById('prevPage').addEventListener('click', () => { if (page > 1) { page--; renderTable(); } });
document.getElementById('nextPage').addEventListener('click', () => { page++; renderTable(); });
renderTable();

// Tab 5: Diff
const diffBox = document.getElementById('diffBox');
if (!DATA.diff) {
  diffBox.innerHTML = '<div class="small">這是第一次掃描，還沒有上一份報告可以比較。下次再跑一次掃描時，這裡會自動顯示新增、已解決與持續存在的漏洞。</div>';
} else {
  const df = DATA.diff;
  const rows = [
    ...df.resolved_sample.map(x => `<tr><td><span class="pill ok">已解決</span></td><td>${esc(x.target)}</td><td class="mono">${esc(x.id)}</td><td class="mono">${esc(x.package)}</td><td>${esc(x.severity)}</td></tr>`),
    ...df.added_sample.map(x => `<tr><td><span class="pill crit">新增</span></td><td>${esc(x.target)}</td><td class="mono">${esc(x.id)}</td><td class="mono">${esc(x.package)}</td><td>${esc(x.severity)}</td></tr>`),
  ].join('') || '<tr><td colspan="5">兩次掃描結果完全相同，無新增或已解決項目。</td></tr>';
  diffBox.innerHTML = `
    <div class="small" style="margin-bottom:12px;">比較對象：<strong>${esc(df.base_dir)}</strong>（${esc(df.base_time)}） → <strong>${esc(df.cur_dir)}</strong></div>
    <div class="kpis">
      <div class="kpi ok"><div class="val">-${df.resolved_count}</div><div class="lbl">已解決</div></div>
      <div class="kpi crit"><div class="val">+${df.added_count}</div><div class="lbl">新增</div></div>
      <div class="kpi"><div class="val">${df.persisted_count}</div><div class="lbl">持續存在</div></div>
    </div>
    <table><thead><tr><th>狀態</th><th>主機</th><th>CVE / 編號</th><th>套件</th><th>嚴重度</th></tr></thead><tbody>${rows}</tbody></table>`;
}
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
            return ""
        return "".join(
            f"<tr><td><span style='color:{color};font-weight:600'>{label}</span></td><td>{html.escape(m.get('target',''))}</td><td style='font-family:monospace'>{html.escape(m.get('id',''))}</td><td style='font-family:monospace'>{html.escape(m.get('package',''))}</td><td>{html.escape(m.get('severity',''))}</td></tr>"
            for k in keys[:300]
            for m in [meta.get(k) or {}]
        )

    body_rows = rows_html(resolved, b, "已解決", "#0E8420") + rows_html(added, n, "新增", "#C7162B")
    if not body_rows:
        body_rows = "<tr><td colspan='5'>兩次掃描無新增或已解決項目。</td></tr>"

    html_path = os.path.join(out_dir, "diff.html")
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(f"""<!doctype html><html lang="zh-Hant"><head><meta charset="utf-8"><title>掃描差異報告</title>
<style>body{{font-family:'Ubuntu','Noto Sans TC',system-ui,sans-serif;background:#F5F5F5;margin:0;color:#1A1A1A}}
header{{background:#2C001E;color:#fff;padding:18px 24px}} main{{max-width:1100px;margin:20px auto;padding:0 16px}}
.card{{background:#fff;border:1px solid #DEDEDE;border-radius:8px;padding:16px;margin-bottom:16px}}
.kpis{{display:flex;gap:14px;flex-wrap:wrap}} .kpi{{flex:1;min-width:160px;background:#F5F5F5;border:1px solid #DEDEDE;border-radius:6px;padding:12px}}
.val{{font-size:26px;font-weight:700}} table{{width:100%;border-collapse:collapse;font-size:13px}} th,td{{padding:7px 8px;border-bottom:1px solid #EAEAEA;text-align:left}}</style></head>
<body><header><h1 style="margin:0;font-size:19px">前後掃描差異比較</h1>
<div style="font-size:12px;opacity:.85">基準：{html.escape(str(b.get('report_dir')))} → 最新：{html.escape(str(n.get('report_dir')))}｜{now_tpe()}</div></header>
<main><div class="card"><div class="kpis">
<div class="kpi"><div class="val" style="color:#0E8420">-{len(resolved)}</div><div>已解決</div></div>
<div class="kpi"><div class="val" style="color:#C7162B">+{len(added)}</div><div>新增</div></div>
<div class="kpi"><div class="val" style="color:#5E2750">{len(persisted)}</div><div>持續存在</div></div>
</div></div>
<div class="card"><h2 style="margin-top:0;font-size:16px">差異明細（各顯示前 300 筆，完整內容請開 diff.csv）</h2>
<table><thead><tr><th>狀態</th><th>主機</th><th>CVE / 編號</th><th>套件</th><th>嚴重度</th></tr></thead>
<tbody>{body_rows}</tbody></table></div></main></body></html>""")
    print(f"DIFF_OK: added={len(added)} resolved={len(resolved)} persisted={len(persisted)} html={html_path} csv={csv_path}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: report_gen.py report <report_dir> <exceptions.json> [prev_summary.json] | diff <base_summary.json> <new_summary.json> <out_dir>", file=sys.stderr)
        sys.exit(2)
    if sys.argv[1] == "report":
        cmd_report(
            sys.argv[2],
            sys.argv[3] if len(sys.argv) > 3 else "",
            sys.argv[4] if len(sys.argv) > 4 else "",
        )
    elif sys.argv[1] == "diff":
        cmd_diff(sys.argv[2], sys.argv[3], sys.argv[4])
    else:
        print(f"Unknown command: {sys.argv[1]}", file=sys.stderr)
        sys.exit(2)
