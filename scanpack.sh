#!/usr/bin/env bash
# Ubuntu Multi-Scanner Pack (16 Guide)
# Fully interactive single entrypoint — no flags required for normal users.
set -euo pipefail

PACK_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="${SCANPACK_BIN_DIR:-${PACK_DIR}/bin}"
CACHE_DIR="${SCANPACK_CACHE_DIR:-${PACK_DIR}/cache}"
REPORT_ROOT="${SCANPACK_REPORT_ROOT:-${PACK_DIR}/reports}"
EXC_DIR="${SCANPACK_EXC_DIR:-${PACK_DIR}/exceptions}"
EXC_FILE="${EXC_DIR}/ignore.json"
WORK_DIR="${SCANPACK_WORK_DIR:-${PACK_DIR}/work}"

mkdir -p "$BIN_DIR" "$CACHE_DIR" "$REPORT_ROOT" "$EXC_DIR" "$WORK_DIR"
[ -f "$EXC_FILE" ] || printf '{"exceptions": []}\n' > "$EXC_FILE"

export TRIVY_CACHE_DIR="${CACHE_DIR}/trivy"
export GRYPE_DB_CACHE_DIR="${CACHE_DIR}/grype"
export OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY="${CACHE_DIR}/osv"
export GRYPE_DB_AUTO_UPDATE=false
mkdir -p "$TRIVY_CACHE_DIR" "$GRYPE_DB_CACHE_DIR" "$OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"

gh_latest_tag() {
  local repo="$1"
  curl -fsSL "https://api.github.com/repos/${repo}/releases/latest" \
    | python3 -c "import sys, json; print(json.load(sys.stdin)['tag_name'])"
}

install_or_update_binary() {
  local tool="$1" repo="$2"
  local latest cur base
  latest="$(gh_latest_tag "$repo")"
  local latest_ver="${latest#v}"
  cur=""
  if [ -x "${BIN_DIR}/${tool}" ]; then
    case "$tool" in
      trivy) cur="$("${BIN_DIR}/trivy" --version 2>/dev/null | awk '/^Version:/{print $2}' || true)" ;;
      syft) cur="$("${BIN_DIR}/syft" --version 2>/dev/null | awk '{print $2}' || true)" ;;
      grype) cur="$("${BIN_DIR}/grype" --version 2>/dev/null | awk '{print $2}' || true)" ;;
      osv-scanner) cur="$("${BIN_DIR}/osv-scanner" --version 2>/dev/null | awk '/^osv-scanner version:/{print $3}' || true)" ;;
    esac
  fi
  if [ "$cur" = "$latest_ver" ]; then
    echo "[SKIP] ${tool} 已是最新版 (${cur})，跳過下載以節省流量。"
    return 0
  fi
  echo "[UPDATE] ${tool}: ${cur:-未安裝} -> ${latest_ver}"
  local tmp
  tmp="$(mktemp -d)"
  base="https://github.com/${repo}/releases/download/${latest}"
  case "$tool" in
    trivy)
      (cd "$tmp" && curl -fsSLO "${base}/trivy_${latest_ver}_Linux-64bit.tar.gz" \
        && curl -fsSLO "${base}/trivy_${latest_ver}_checksums.txt" \
        && sha256sum --check --ignore-missing "trivy_${latest_ver}_checksums.txt" \
        && tar -xzf "trivy_${latest_ver}_Linux-64bit.tar.gz" -C "$BIN_DIR" trivy)
      ;;
    syft)
      (cd "$tmp" && curl -fsSLO "${base}/syft_${latest_ver}_linux_amd64.tar.gz" \
        && curl -fsSLO "${base}/syft_${latest_ver}_checksums.txt" \
        && sha256sum --check --ignore-missing "syft_${latest_ver}_checksums.txt" \
        && tar -xzf "syft_${latest_ver}_linux_amd64.tar.gz" -C "$BIN_DIR" syft)
      ;;
    grype)
      (cd "$tmp" && curl -fsSLO "${base}/grype_${latest_ver}_linux_amd64.tar.gz" \
        && curl -fsSLO "${base}/grype_${latest_ver}_checksums.txt" \
        && sha256sum --check --ignore-missing "grype_${latest_ver}_checksums.txt" \
        && tar -xzf "grype_${latest_ver}_linux_amd64.tar.gz" -C "$BIN_DIR" grype)
      ;;
    osv-scanner)
      (cd "$tmp" && curl -fsSLO "${base}/osv-scanner_linux_amd64" \
        && curl -fsSLO "${base}/osv-scanner_SHA256SUMS" \
        && grep "osv-scanner_linux_amd64" osv-scanner_SHA256SUMS | sha256sum -c - \
        && mv -f osv-scanner_linux_amd64 "${BIN_DIR}/osv-scanner" \
        && chmod +x "${BIN_DIR}/osv-scanner")
      ;;
  esac
  chmod +x "${BIN_DIR}/${tool}"
  rm -rf "$tmp"
}

menu_update() {
  echo "=== 1) 安裝 / 檢查更新掃描工具與弱點資料庫 ==="
  install_or_update_binary trivy aquasecurity/trivy
  install_or_update_binary syft anchore/syft
  install_or_update_binary grype anchore/grype
  install_or_update_binary osv-scanner google/osv-scanner
  echo "--- 更新弱點資料庫 ---"
  "${BIN_DIR}/trivy" image --download-db-only -q && echo "[OK] Trivy DB 已更新"
  "${BIN_DIR}/grype" db update && echo "[OK] Grype DB 已更新"
  echo "[INFO] OSV-Scanner 將於掃描 lockfile 時自動更新輕量 PyPI/npm DB；大型 OS SBOM 自動改走 api.osv.dev 避免 OOM。"
}

collect_local_runtime() {
  local out_json="$1"
  python3 - "$out_json" <<'PY'
import json, os, shutil, subprocess, sys
out = sys.argv[1]
def run(cmd):
    try:
        return subprocess.check_output(cmd, shell=True, stderr=subprocess.DEVNULL, text=True).strip()
    except Exception:
        return ""
os_pretty = ""
if os.path.exists("/etc/os-release"):
    for ln in open("/etc/os-release"):
        if ln.startswith("PRETTY_NAME="):
            os_pretty = ln.split("=", 1)[1].strip().strip('"')
reboot = os.path.exists("/var/run/reboot-required")
reboot_pkgs = []
if os.path.exists("/var/run/reboot-required.pkgs"):
    reboot_pkgs = [l.strip() for l in open("/var/run/reboot-required.pkgs") if l.strip()]
mods = []
lsmod_out = run("lsmod")
if lsmod_out:
    for ln in lsmod_out.splitlines()[1:]:
        parts = ln.split()
        if parts:
            mods.append(parts[0])
lp = "未安裝"
if shutil.which("canonical-livepatch"):
    lp_out = run("canonical-livepatch status --format json")
    lp = "已安裝" if lp_out else "已安裝（未啟用或無權限）"
data = {
    "os_pretty": os_pretty or "Linux",
    "kernel_running": run("uname -r") or "N/A",
    "reboot_required": reboot,
    "reboot_pkgs": reboot_pkgs,
    "livepatch": lp,
    "eol": ("20.04" in os_pretty),
    "eol_note": "已過標準支援，建議評估升級或 Ubuntu Pro ESM" if "20.04" in os_pretty else "",
    "modules": sorted(set(mods)),
}
with open(out, "w", encoding="utf-8") as f:
    json.dump(data, f, ensure_ascii=False, indent=2)
PY
}

collect_dir_runtime() {
  local src_dir="$1" out_json="$2"
  python3 - "$src_dir" "$out_json" <<'PY'
import json, os, sys
src, out = sys.argv[1], sys.argv[2]
os_pretty = "Unknown"
osrel = os.path.join(src, "etc/os-release")
if os.path.exists(osrel):
    for ln in open(osrel, errors="replace"):
        if ln.startswith("PRETTY_NAME="):
            os_pretty = ln.split("=", 1)[1].strip().strip('"')
kver = "N/A"
kfile = os.path.join(src, "meta/uname_r")
if os.path.exists(kfile):
    kver = open(kfile, errors="replace").read().strip()
mods = []
mfile = os.path.join(src, "meta/lsmod")
if os.path.exists(mfile):
    for ln in open(mfile, errors="replace").read().splitlines()[1:]:
        p = ln.split()
        if p:
            mods.append(p[0])
reboot = os.path.exists(os.path.join(src, "var/run/reboot-required")) or os.path.exists(os.path.join(src, "meta/reboot-required"))
data = {
    "os_pretty": os_pretty,
    "kernel_running": kver,
    "reboot_required": reboot,
    "reboot_pkgs": [],
    "livepatch": "N/A（離線採集包）",
    "eol": ("20.04" in os_pretty),
    "eol_note": "已過標準支援，建議評估升級或 Ubuntu Pro ESM" if "20.04" in os_pretty else "",
    "modules": sorted(set(mods)),
}
with open(out, "w", encoding="utf-8") as f:
    json.dump(data, f, ensure_ascii=False, indent=2)
PY
}

scan_rootfs_target() {
  local name="$1" src_dir="$2" raw_dir="$3" engines="$4"
  echo "--- 掃描離線目錄：${name} (${src_dir}) ---"
  collect_dir_runtime "$src_dir" "${raw_dir}/${name}-runtime.json"
  if [[ "$engines" == *"trivy"* ]]; then
    "${BIN_DIR}/trivy" rootfs "$src_dir" --offline-scan --skip-db-update --format json --output "${raw_dir}/${name}-trivy.json" -q || true
  fi
  if [[ "$engines" == *"grype"* ]] || [[ "$engines" == *"osv"* ]]; then
    "${BIN_DIR}/syft" scan "dir:${src_dir}" -o "cyclonedx-json=${raw_dir}/${name}.cdx.json" -q || true
  fi
  if [[ "$engines" == *"grype"* ]] && [ -s "${raw_dir}/${name}.cdx.json" ]; then
    "${BIN_DIR}/grype" "sbom:${raw_dir}/${name}.cdx.json" -o json --file "${raw_dir}/${name}-grype.json" -q || true
  fi
  if [[ "$engines" == *"osv"* ]] && [ -s "${raw_dir}/${name}.cdx.json" ]; then
    # Use API mode for OS SBOMs to avoid 928M Ubuntu/all.zip OOM on 4GiB hosts
    "${BIN_DIR}/osv-scanner" scan source --verbosity error "${raw_dir}/${name}.cdx.json" --format json --output-file "${raw_dir}/${name}-osv.json" || true
  fi
}

scan_archive_target() {
  local name="$1" tar_path="$2" raw_dir="$3" engines="$4"
  echo "--- 掃描容器映像封存檔：${name} (${tar_path}) ---"
  printf '{"os_pretty":"Container Image (.tar)","kernel_running":"共用宿主機核心","reboot_required":false,"reboot_pkgs":[],"livepatch":"N/A","eol":false,"eol_note":"","modules":[]}\n' > "${raw_dir}/${name}-runtime.json"
  if [[ "$engines" == *"trivy"* ]]; then
    "${BIN_DIR}/trivy" image --input "$tar_path" --offline-scan --skip-db-update --format json --output "${raw_dir}/${name}-trivy.json" -q || true
  fi
  if [[ "$engines" == *"grype"* ]]; then
    "${BIN_DIR}/syft" scan "docker-archive:${tar_path}" -o "cyclonedx-json=${raw_dir}/${name}.cdx.json" -q || true
    if [ -s "${raw_dir}/${name}.cdx.json" ]; then
      "${BIN_DIR}/grype" "sbom:${raw_dir}/${name}.cdx.json" -o json --file "${raw_dir}/${name}-grype.json" -q || true
    fi
  fi
  if [[ "$engines" == *"osv"* ]]; then
    "${BIN_DIR}/osv-scanner" scan image --archive "$tar_path" --verbosity error --format json --output-file "${raw_dir}/${name}-osv.json" || true
  fi
}

run_scan_job() {
  local mode="$1" path_arg="$2" engines="$3"
  local ts report_dir raw_dir
  ts="$(date +%Y%m%d-%H%M%S)"
  report_dir="${REPORT_ROOT}/${ts}"
  raw_dir="${report_dir}/raw"
  mkdir -p "$raw_dir"

  python3 - "$mode" "$path_arg" "$report_dir" <<'PY'
import json, os, sys
mode, arg, rdir = sys.argv[1], sys.argv[2], sys.argv[3]
targets = []
if mode == "local":
    targets.append({"name": os.uname().nodename, "kind": "local-host", "src": "/"})
elif mode == "collected":
    for entry in sorted(os.listdir(arg)):
        p = os.path.join(arg, entry)
        if os.path.isdir(p):
            targets.append({"name": entry, "kind": "host-collected", "src": p})
elif mode == "tar":
    if os.path.isdir(arg):
        for entry in sorted(os.listdir(arg)):
            if entry.endswith(".tar"):
                targets.append({"name": entry[:-4], "kind": "container-tar", "src": os.path.join(arg, entry)})
    elif os.path.isfile(arg):
        targets.append({"name": os.path.basename(arg).removesuffix(".tar"), "kind": "container-tar", "src": arg})
with open(os.path.join(rdir, "targets.json"), "w", encoding="utf-8") as f:
    json.dump(targets, f, ensure_ascii=False, indent=2)
PY

  local count
  count="$(python3 -c "import json; print(len(json.load(open('${report_dir}/targets.json'))))")"
  if [ "$count" -eq 0 ]; then
    echo "[ERROR] 找不到可掃描的目標（mode=${mode}, path=${path_arg}）。"
    rm -rf "$report_dir"
    return 1
  fi

  local idx=0
  while [ "$idx" -lt "$count" ]; do
    local tname tkind tsrc
    tname="$(python3 -c "import json; print(json.load(open('${report_dir}/targets.json'))[$idx]['name'])")"
    tkind="$(python3 -c "import json; print(json.load(open('${report_dir}/targets.json'))[$idx]['kind'])")"
    tsrc="$(python3 -c "import json; print(json.load(open('${report_dir}/targets.json'))[$idx]['src'])")"
    if [ "$tkind" = "container-tar" ]; then
      scan_archive_target "$tname" "$tsrc" "$raw_dir" "$engines"
    elif [ "$tkind" = "local-host" ]; then
      collect_local_runtime "${raw_dir}/${tname}-runtime.json"
      if [[ "$engines" == *"trivy"* ]]; then
        "${BIN_DIR}/trivy" rootfs / --offline-scan --skip-db-update --format json --output "${raw_dir}/${tname}-trivy.json" -q || true
      fi
      if [[ "$engines" == *"grype"* ]]; then
        "${BIN_DIR}/syft" scan dir:/var/lib/dpkg -o "cyclonedx-json=${raw_dir}/${tname}.cdx.json" -q || true
        "${BIN_DIR}/grype" "sbom:${raw_dir}/${tname}.cdx.json" -o json --file "${raw_dir}/${tname}-grype.json" -q || true
      fi
    else
      scan_rootfs_target "$tname" "$tsrc" "$raw_dir" "$engines"
    fi
    idx=$((idx + 1))
  done

  python3 "${PACK_DIR}/report_gen.py" report "$report_dir" "$EXC_FILE"
  echo "REPORT_DIR=${report_dir}"
}

menu_scan() {
  echo "=== 2) 開始掃描 ==="
  echo "請選擇掃描標的："
  echo "  1) 既有離線採集資料夾（內含多個主機子目錄）"
  echo "  2) Podman 容器映像 .tar 檔（或含 .tar 的資料夾）"
  echo "  3) 本機（零侵入唯讀掃描）"
  read -r -p "選擇 [1-3]: " tsel
  local mode="collected" path_arg=""
  case "$tsel" in
    1) mode="collected"; read -r -p "請輸入資料夾路徑: " path_arg ;;
    2) mode="tar"; read -r -p "請輸入 .tar 檔或資料夾路徑: " path_arg ;;
    3) mode="local"; path_arg="/" ;;
    *) echo "已取消"; return 0 ;;
  esac
  echo "請選擇掃描引擎："
  echo "  1) 全部 3 套交叉比對（推薦）"
  echo "  2) 僅 Trivy"
  echo "  3) 僅 Syft + Grype"
  echo "  4) 僅 OSV-Scanner"
  read -r -p "選擇 [1-4]: " esel
  local engines="trivy,grype,osv"
  case "$esel" in
    1) engines="trivy,grype,osv" ;;
    2) engines="trivy" ;;
    3) engines="grype" ;;
    4) engines="osv" ;;
    *) echo "已取消"; return 0 ;;
  esac
  run_scan_job "$mode" "$path_arg" "$engines"
}

menu_reports() {
  echo "=== 3) 最近掃描報告清單 ==="
  if [ -z "$(ls -A "$REPORT_ROOT" 2>/dev/null || true)" ]; then
    echo "尚無報告。"
    return 0
  fi
  ls -1dt "${REPORT_ROOT}"/* | head -n 10 | while read -r d; do
    if [ -f "${d}/report.html" ]; then
      echo "- ${d}/report.html"
    elif [ -f "${d}/diff.html" ]; then
      echo "- ${d}/diff.html"
    fi
  done
}

menu_diff() {
  echo "=== 4) 比較兩次掃描差異（Day 2 Diff） ==="
  mapfile -t rdirs < <(ls -1d "${REPORT_ROOT}"/*/summary.json 2>/dev/null | sort || true)
  if [ "${#rdirs[@]}" -lt 2 ]; then
    echo "至少需要 2 份含 summary.json 的報告才能比較。"
    return 0
  fi
  local i=1
  for s in "${rdirs[@]}"; do
    echo "  ${i}) $(basename "$(dirname "$s")")"
    i=$((i + 1))
  done
  read -r -p "選擇基準報告編號: " bidx
  read -r -p "選擇新報告編號: " nidx
  local out_dir="${REPORT_ROOT}/diff-$(date +%Y%m%d-%H%M%S)"
  python3 "${PACK_DIR}/report_gen.py" diff "${rdirs[$((bidx-1))]}" "${rdirs[$((nidx-1))]}" "$out_dir"
}

menu_exceptions() {
  echo "=== 5) 例外 / 風險接受清單（${EXC_FILE}） ==="
  echo "  1) 檢視目前例外"
  echo "  2) 新增例外"
  echo "  3) 清空例外"
  read -r -p "選擇 [1-3]: " xsel
  case "$xsel" in
    1) cat "$EXC_FILE" ;;
    2)
      read -r -p "CVE / ID（必填）: " xid
      read -r -p "適用主機/映像（預設 *）: " xtgt; xtgt="${xtgt:-*}"
      read -r -p "適用套件（預設 *）: " xpkg; xpkg="${xpkg:-*}"
      read -r -p "接受/忽略理由: " xrsn
      read -r -p "到期日 YYYY-MM-DD（選填）: " xexp
      python3 - "$EXC_FILE" "$xid" "$xtgt" "$xpkg" "$xrsn" "$xexp" <<'PY'
import json, sys
fp, xid, xtgt, xpkg, xrsn, xexp = sys.argv[1:7]
d = json.load(open(fp))
d.setdefault("exceptions", []).append({"id": xid, "target": xtgt, "package": xpkg, "reason": xrsn, "expires": xexp})
json.dump(d, open(fp, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
print("EXCEPTION_ADDED:", xid)
PY
      ;;
    3) printf '{"exceptions": []}\n' > "$EXC_FILE"; echo "已清空例外。" ;;
  esac
}

menu_clean() {
  echo "=== 6) 環境與暫存清除 ==="
  echo "  1) 清除暫存工作區 (${WORK_DIR})"
  echo "  2) 清除所有歷史報告 (${REPORT_ROOT})"
  echo "  3) 清除離線資料庫快取 (${CACHE_DIR})"
  read -r -p "選擇 [1-3]（其他鍵取消）: " csel
  local target=""
  case "$csel" in
    1) target="$WORK_DIR" ;;
    2) target="$REPORT_ROOT" ;;
    3) target="$CACHE_DIR" ;;
    *) echo "已取消"; return 0 ;;
  esac
  echo "即將清空：${target}"
  du -sh "$target" 2>/dev/null || true
  read -r -p "確認刪除？[y/N]: " ans
  if [[ "$ans" == "y" || "$ans" == "Y" ]]; then
    rm -rf "${target:?}"/*
    echo "[OK] 已清空 ${target}"
  else
    echo "已取消"
  fi
}

main_menu() {
  while true; do
    echo ""
    echo "=== Ubuntu Multi-Scanner Pack（全互動式）==="
    echo "  1) 安裝 / 檢查更新掃描工具與弱點資料庫（已最新不重複下載）"
    echo "  2) 開始掃描（離線採集 / Podman .tar / 本機）"
    echo "  3) 查看最近報告清單"
    echo "  4) 比較兩次掃描差異（Day 2 Diff）"
    echo "  5) 管理例外 / 風險接受清單"
    echo "  6) 環境與暫存清除"
    echo "  0) 離開"
    read -r -p "請選擇 [0-6]: " choice
    case "$choice" in
      1) menu_update ;;
      2) menu_scan ;;
      3) menu_reports ;;
      4) menu_diff ;;
      5) menu_exceptions ;;
      6) menu_clean ;;
      0) echo "Bye!"; exit 0 ;;
      *) echo "無效選項，請輸入 0-6" ;;
    esac
  done
}

# Internal non-interactive hook solely for automated/cron usage; interactive menu is default.
if [ "${1:-}" = "auto" ]; then
  case "${2:-}" in
    update) menu_update ;;
    scan) run_scan_job "${3:-collected}" "${4:-}" "${5:-trivy,grype,osv}" ;;
    diff) python3 "${PACK_DIR}/report_gen.py" diff "$3" "$4" "$5" ;;
    *) echo "Unknown auto action" >&2; exit 1 ;;
  esac
  exit 0
fi

main_menu
