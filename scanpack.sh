#!/usr/bin/env bash
# ucss-pack v0.2.1
# Blue-background TUI (whiptail/dialog) kept visible during install/update/scan via --gauge.
# Dynamic paths relative to $PACK_DIR — works anywhere and as non-root user.
set -euo pipefail

PACK_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="${SCANPACK_BIN_DIR:-${PACK_DIR}/bin}"
CACHE_DIR="${SCANPACK_CACHE_DIR:-${PACK_DIR}/cache}"
REPORT_ROOT="${SCANPACK_REPORT_ROOT:-${PACK_DIR}/reports}"
EXC_DIR="${SCANPACK_EXC_DIR:-${PACK_DIR}/exceptions}"
EXC_FILE="${EXC_DIR}/ignore.json"
WORK_DIR="${SCANPACK_WORK_DIR:-${PACK_DIR}/work}"
PREVIEW_PORT="${SCANPACK_PREVIEW_PORT:-18473}"

mkdir -p "$BIN_DIR" "$CACHE_DIR" "$REPORT_ROOT" "$EXC_DIR" "$WORK_DIR"
[ -f "$EXC_FILE" ] || printf '{"exceptions": []}\n' > "$EXC_FILE"

export TRIVY_CACHE_DIR="${CACHE_DIR}/trivy"
export GRYPE_DB_CACHE_DIR="${CACHE_DIR}/grype"
export OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY="${CACHE_DIR}/osv"
export GRYPE_DB_AUTO_UPDATE=false
mkdir -p "$TRIVY_CACHE_DIR" "$GRYPE_DB_CACHE_DIR" "$OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"

TUI=""
if [ -t 0 ] && [ -t 1 ]; then
  if command -v whiptail >/dev/null 2>&1; then
    TUI="whiptail"
  elif command -v dialog >/dev/null 2>&1; then
    TUI="dialog"
  fi
fi

export NEWT_COLORS="${NEWT_COLORS:-root=,blue window=black,lightgray border=black,lightgray shadow=black,black title=blue,lightgray button=white,blue actbutton=white,red listbox=black,lightgray actlistbox=white,blue entry=black,white}"

tui_msg() {
  local title="$1" text="$2" h="${3:-18}" w="${4:-76}"
  if [ -n "$TUI" ]; then
    "$TUI" --title "$title" --scrolltext --msgbox "$text" "$h" "$w"
  else
    printf "\n[%s]\n%s\n" "$title" "$text"
  fi
}

tui_yesno() {
  local title="$1" text="$2"
  if [ -n "$TUI" ]; then
    "$TUI" --title "$title" --yesno "$text" 12 72
  else
    local ans=""
    read -r -p "${text} [y/N]: " ans
    [[ "$ans" == "y" || "$ans" == "Y" ]]
  fi
}

tui_input() {
  local title="$1" prompt="$2" default_val="${3:-}"
  if [ -n "$TUI" ]; then
    "$TUI" --title "$title" --inputbox "$prompt" 11 72 "$default_val" 3>&1 1>&2 2>&3 || true
  else
    local val=""
    read -r -p "${prompt} [${default_val}]: " val
    printf '%s' "${val:-$default_val}"
  fi
}

# Clean blue TUI path browser — starts at $PACK_DIR, hides internal tags via clean numbers
browse_path() {
  local mode="$1" start_dir="${2:-$PACK_DIR}"
  local cur="$start_dir"
  [ -d "$cur" ] || cur="$HOME"
  if [ -z "$TUI" ]; then
    read -r -p "請輸入路徑 [${cur}]: " p
    printf '%s' "${p:-$cur}"
    return 0
  fi
  if [ "$TUI" = "dialog" ]; then
    if [ "$mode" = "dir" ]; then
      dialog --title "選擇資料夾" --dselect "${cur}/" 20 74 3>&1 1>&2 2>&3 || true
    else
      dialog --title "選擇 .tar 檔案或資料夾" --fselect "${cur}/" 20 74 3>&1 1>&2 2>&3 || true
    fi
    return 0
  fi
  while true; do
    local -a keys=() menu_args=()
    local idx=1
    keys+=("SELECT:${cur}")
    menu_args+=("0" "✓ 選取目前資料夾：${cur}")
    if [ "$cur" != "/" ]; then
      keys+=("UP")
      menu_args+=(".." "← 回上一層")
    fi
    local entry base
    while IFS= read -r entry; do
      [ -n "$entry" ] || continue
      base="$(basename "$entry")"
      keys+=("DIR:${base}")
      menu_args+=("${idx}" "[資料夾] ${base}/")
      idx=$((idx + 1))
    done < <(find "$cur" -maxdepth 1 -mindepth 1 -type d ! -name ".*" 2>/dev/null | sort || true)
    if [ "$mode" = "tar" ]; then
      while IFS= read -r entry; do
        [ -n "$entry" ] || continue
        base="$(basename "$entry")"
        keys+=("FILE:${base}")
        menu_args+=("${idx}" "[映像檔] ${base}")
        idx=$((idx + 1))
      done < <(find "$cur" -maxdepth 1 -mindepth 1 -type f -name "*.tar" 2>/dev/null | sort || true)
    fi
    local choice
    choice="$(whiptail --title "選擇路徑（${cur}）" --menu "用方向鍵移動，Enter 進入資料夾或選取：" 22 76 14 "${menu_args[@]}" 3>&1 1>&2 2>&3 || true)"
    [ -n "$choice" ] || return 0
    if [ "$choice" = "0" ]; then
      printf '%s' "$cur"
      return 0
    elif [ "$choice" = ".." ]; then
      cur="$(dirname "$cur")"
    else
      local mapped="${keys[$((choice + (cur != "/" ? 1 : 0)))]}"
      if [[ "$mapped" == DIR:* ]]; then
        cur="${cur%/}/${mapped#DIR:}"
      elif [[ "$mapped" == FILE:* ]]; then
        printf '%s' "${cur%/}/${mapped#FILE:}"
        return 0
      fi
    fi
  done
}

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
    echo "[略過] ${tool} 已是最新版（${cur}），跳過不下載。"
    return 0
  fi
  echo "[更新] ${tool}：${cur:-未安裝} → ${latest_ver}"
  local tmp
  tmp="$(mktemp -d)"
  base="https://github.com/${repo}/releases/download/${latest}"
  case "$tool" in
    trivy)
      (cd "$tmp" && curl -fsSLO "${base}/trivy_${latest_ver}_Linux-64bit.tar.gz" \
        && curl -fsSLO "${base}/trivy_${latest_ver}_checksums.txt" \
        && sha256sum --check --ignore-missing "trivy_${latest_ver}_checksums.txt" >/dev/null \
        && tar -xzf "trivy_${latest_ver}_Linux-64bit.tar.gz" -C "$BIN_DIR" trivy)
      ;;
    syft)
      (cd "$tmp" && curl -fsSLO "${base}/syft_${latest_ver}_linux_amd64.tar.gz" \
        && curl -fsSLO "${base}/syft_${latest_ver}_checksums.txt" \
        && sha256sum --check --ignore-missing "syft_${latest_ver}_checksums.txt" >/dev/null \
        && tar -xzf "syft_${latest_ver}_linux_amd64.tar.gz" -C "$BIN_DIR" syft)
      ;;
    grype)
      (cd "$tmp" && curl -fsSLO "${base}/grype_${latest_ver}_linux_amd64.tar.gz" \
        && curl -fsSLO "${base}/grype_${latest_ver}_checksums.txt" \
        && sha256sum --check --ignore-missing "grype_${latest_ver}_checksums.txt" >/dev/null \
        && tar -xzf "grype_${latest_ver}_linux_amd64.tar.gz" -C "$BIN_DIR" grype)
      ;;
    osv-scanner)
      (cd "$tmp" && curl -fsSLO "${base}/osv-scanner_linux_amd64" \
        && curl -fsSLO "${base}/osv-scanner_SHA256SUMS" \
        && grep "osv-scanner_linux_amd64" osv-scanner_SHA256SUMS | sha256sum -c - >/dev/null \
        && mv -f osv-scanner_linux_amd64 "${BIN_DIR}/osv-scanner" \
        && chmod +x "${BIN_DIR}/osv-scanner")
      ;;
  esac
  chmod +x "${BIN_DIR}/${tool}"
  rm -rf "$tmp"
  echo "[完成] ${tool} ${latest_ver}（SHA256 驗證通過）"
}

run_update_selected() {
  local selected="$1" log_file="${2:-}"
  local write_log=false
  [ -n "$log_file" ] && write_log=true
  emit() {
    local pct="$1" msg="$2"
    if [ -n "$TUI" ] && [ "$write_log" = true ]; then
      printf "XXX\n%d\n%s\nXXX\n" "$pct" "$msg"
    else
      echo "$msg"
    fi
  }
  log_out() {
    if [ "$write_log" = true ]; then
      tee -a "$log_file" >/dev/null
    else
      cat
    fi
  }
  if [[ "$selected" == *"trivy"* ]]; then
    emit 10 "正在檢查／安裝 Trivy..."
    install_or_update_binary trivy aquasecurity/trivy 2>&1 | log_out
    emit 28 "正在更新 Trivy 漏洞資料庫（約 1.9G）..."
    "${BIN_DIR}/trivy" image --download-db-only -q 2>&1 | log_out
    echo "[完成] Trivy 資料庫已更新" | log_out
  fi
  if [[ "$selected" == *"grype"* ]]; then
    emit 45 "正在檢查／安裝 Syft..."
    install_or_update_binary syft anchore/syft 2>&1 | log_out
    emit 58 "正在檢查／安裝 Grype..."
    install_or_update_binary grype anchore/grype 2>&1 | log_out
    emit 72 "正在更新 Grype 漏洞資料庫（約 4.1G）..."
    "${BIN_DIR}/grype" db update 2>&1 | log_out
    echo "[完成] Grype 資料庫已更新" | log_out
  fi
  if [[ "$selected" == *"osv"* ]]; then
    emit 88 "正在檢查／安裝 OSV-Scanner..."
    install_or_update_binary osv-scanner google/osv-scanner 2>&1 | log_out
    echo "[提醒] OSV-Scanner 在掃描 Python/Node 時會更新輕量庫；大型 OS SBOM 會改查 api.osv.dev。" | log_out
  fi
  emit 100 "安裝／更新完成。"
}

menu_update() {
  local selected=""
  if [ -n "$TUI" ]; then
    selected="$("$TUI" --title "安裝／更新掃描工具（空白鍵勾選）" --checklist \
      "請勾選要安裝或更新的工具組（已是最新版會跳過不下載）：" 17 78 4 \
      "trivy" "OS／容器／lockfile 快掃主力（DB 約 1.9G）" ON \
      "grype" "Syft+Grype：標準 SBOM、EPSS/Risk 與 OpenVEX（DB 約 4.1G）" OFF \
      "osv"   "OSV-Scanner：Python/Node 相依與修復建議（約 253M）" OFF \
      3>&1 1>&2 2>&3 || true)"
    [ -n "$selected" ] || return 0
    local logf
    logf="$(mktemp)"
    ( run_update_selected "$selected" "$logf" ) | "$TUI" --title "正在安裝／更新（請稍候）" --gauge "準備中..." 9 74 0
    tui_msg "安裝／更新結果" "$(tail -n 25 "$logf")" 20 78
    rm -f "$logf"
  else
    echo "=== 工具適用場景 ==="
    echo "  trivy : OS／容器／lockfile 快掃主力（DB 約 1.9G）"
    echo "  grype : Syft+Grype，標準 SBOM、EPSS/Risk 與 OpenVEX（DB 約 4.1G）"
    echo "  osv   : OSV-Scanner，Python/Node 相依強項（約 253M）"
    read -r -p "請輸入要安裝的工具（空白分隔，例如 trivy grype osv）: " selected
    [ -n "$selected" ] || return 0
    run_update_selected "$selected"
  fi
}

collect_local_runtime() {
  local out_json="$1"
  python3 - "$out_json" <<'PY'
import hashlib, json, os, shutil, subprocess, sys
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
mid = ""
if os.path.exists("/etc/machine-id"):
    mid = open("/etc/machine-id").read().strip()
uid_seed = mid if mid else f"{os.uname().nodename}:{os_pretty}"
target_uid = "host-" + hashlib.sha256(uid_seed.encode("utf-8")).hexdigest()[:12]
reboot = os.path.exists("/var/run/reboot-required")
reboot_pkgs = [l.strip() for l in open("/var/run/reboot-required.pkgs") if l.strip()] if os.path.exists("/var/run/reboot-required.pkgs") else []
mods = sorted({ln.split()[0] for ln in run("lsmod").splitlines()[1:] if ln.split()})
lp = "未安裝"
if shutil.which("canonical-livepatch"):
    lp = "已安裝" if run("canonical-livepatch status --format json") else "已安裝（未啟用或無權限）"
data = {
    "target_uid": target_uid,
    "os_pretty": os_pretty or "Linux",
    "kernel_running": run("uname -r") or "N/A",
    "reboot_required": reboot,
    "reboot_pkgs": reboot_pkgs,
    "livepatch": lp,
    "eol": ("20.04" in os_pretty),
    "eol_note": "已過標準支援，建議規劃升級或評估 Ubuntu Pro ESM" if "20.04" in os_pretty else "",
    "modules": mods,
}
json.dump(data, open(out, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
PY
}

collect_dir_runtime() {
  local src_dir="$1" out_json="$2"
  python3 - "$src_dir" "$out_json" <<'PY'
import hashlib, json, os, sys
src, out = sys.argv[1], sys.argv[2]
os_pretty = "Unknown"
osrel = os.path.join(src, "etc/os-release")
if os.path.exists(osrel):
    for ln in open(osrel, errors="replace"):
        if ln.startswith("PRETTY_NAME="):
            os_pretty = ln.split("=", 1)[1].strip().strip('"')
mid = ""
for mpath in (os.path.join(src, "meta/machine_id"), os.path.join(src, "etc/machine-id")):
    if os.path.exists(mpath):
        mid = open(mpath, errors="replace").read().strip()
        if mid:
            break
seed = mid if mid else f"{os.path.basename(src)}:{os_pretty}"
target_uid = "host-" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:12]
kver = open(os.path.join(src, "meta/uname_r"), errors="replace").read().strip() if os.path.exists(os.path.join(src, "meta/uname_r")) else "N/A"
mods = []
mfile = os.path.join(src, "meta/lsmod")
if os.path.exists(mfile):
    mods = sorted({ln.split()[0] for ln in open(mfile, errors="replace").read().splitlines()[1:] if ln.split()})
reboot = os.path.exists(os.path.join(src, "var/run/reboot-required")) or os.path.exists(os.path.join(src, "meta/reboot-required"))
data = {
    "target_uid": target_uid,
    "os_pretty": os_pretty,
    "kernel_running": kver,
    "reboot_required": reboot,
    "reboot_pkgs": [],
    "livepatch": "未提供（離線採集）",
    "eol": ("20.04" in os_pretty),
    "eol_note": "已過標準支援，建議規劃升級或評估 Ubuntu Pro ESM" if "20.04" in os_pretty else "",
    "modules": mods,
}
json.dump(data, open(out, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
PY
}

scan_rootfs_target() {
  local name="$1" src_dir="$2" raw_dir="$3" engines="$4"
  collect_dir_runtime "$src_dir" "${raw_dir}/${name}-runtime.json"
  if [[ "$engines" == *"trivy"* ]] && [ -x "${BIN_DIR}/trivy" ]; then
    "${BIN_DIR}/trivy" rootfs "$src_dir" --offline-scan --skip-db-update --format json --output "${raw_dir}/${name}-trivy.json" -q || true
  fi
  if ([[ "$engines" == *"grype"* ]] || [[ "$engines" == *"osv"* ]]) && [ -x "${BIN_DIR}/syft" ]; then
    "${BIN_DIR}/syft" scan "dir:${src_dir}" -o "cyclonedx-json=${raw_dir}/${name}.cdx.json" -q || true
  fi
  if [[ "$engines" == *"grype"* ]] && [ -x "${BIN_DIR}/grype" ] && [ -s "${raw_dir}/${name}.cdx.json" ]; then
    "${BIN_DIR}/grype" "sbom:${raw_dir}/${name}.cdx.json" -o json --file "${raw_dir}/${name}-grype.json" -q || true
  fi
  if [[ "$engines" == *"osv"* ]] && [ -x "${BIN_DIR}/osv-scanner" ] && [ -s "${raw_dir}/${name}.cdx.json" ]; then
    "${BIN_DIR}/osv-scanner" scan source --verbosity error "${raw_dir}/${name}.cdx.json" --format json --output-file "${raw_dir}/${name}-osv.json" || true
  fi
}

scan_archive_target() {
  local name="$1" tar_path="$2" raw_dir="$3" engines="$4"
  local img_id=""
  img_id="$(tar -xOf "$tar_path" manifest.json 2>/dev/null | python3 -c "import sys,json; d=json.load(sys.stdin); print(d[0].get('Config','').removesuffix('.json')[:16])" 2>/dev/null || true)"
  python3 - "$name" "$img_id" "${raw_dir}/${name}-runtime.json" <<'PY'
import hashlib, json, sys
name, img_id, out = sys.argv[1:4]
tuid = "ctr-" + hashlib.sha256(name.encode("utf-8")).hexdigest()[:12]
json.dump({
    "target_uid": tuid,
    "image_id": img_id,
    "os_pretty": "容器映像 (.tar)",
    "kernel_running": "共用宿主機核心",
    "reboot_required": False,
    "reboot_pkgs": [],
    "livepatch": "不適用",
    "eol": False,
    "eol_note": "",
    "modules": [],
}, open(out, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
PY
  if [[ "$engines" == *"trivy"* ]] && [ -x "${BIN_DIR}/trivy" ]; then
    "${BIN_DIR}/trivy" image --input "$tar_path" --offline-scan --skip-db-update --format json --output "${raw_dir}/${name}-trivy.json" -q || true
  fi
  if [[ "$engines" == *"grype"* ]] && [ -x "${BIN_DIR}/syft" ] && [ -x "${BIN_DIR}/grype" ]; then
    "${BIN_DIR}/syft" scan "docker-archive:${tar_path}" -o "cyclonedx-json=${raw_dir}/${name}.cdx.json" -q || true
    [ -s "${raw_dir}/${name}.cdx.json" ] && "${BIN_DIR}/grype" "sbom:${raw_dir}/${name}.cdx.json" -o json --file "${raw_dir}/${name}-grype.json" -q || true
  fi
  if [[ "$engines" == *"osv"* ]] && [ -x "${BIN_DIR}/osv-scanner" ]; then
    "${BIN_DIR}/osv-scanner" scan image --archive "$tar_path" --verbosity error --format json --output-file "${raw_dir}/${name}-osv.json" || true
  fi
}

run_scan_job() {
  local mode="$1" path_arg="$2" engines="$3" use_gauge="${4:-false}" summary_out="${5:-}"
  local ts report_dir raw_dir
  ts="$(date +%Y%m%d-%H%M%S)"
  report_dir="${REPORT_ROOT}/${ts}"
  raw_dir="${report_dir}/raw"
  mkdir -p "$raw_dir"

  emit_g() {
    local pct="$1" msg="$2"
    if [ "$use_gauge" = true ]; then
      printf "XXX\n%d\n%s\nXXX\n" "$pct" "$msg"
    else
      echo "$msg"
    fi
  }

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
json.dump(targets, open(os.path.join(rdir, "targets.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=2)
PY

  local count
  count="$(python3 -c "import json; print(len(json.load(open('${report_dir}/targets.json'))))")"
  if [ "$count" -eq 0 ]; then
    [ -n "$summary_out" ] && echo "找不到可掃描的目標（${path_arg}）。" > "$summary_out"
    rm -rf "$report_dir"
    return 1
  fi

  local idx=0
  while [ "$idx" -lt "$count" ]; do
    local tname tkind tsrc pct
    tname="$(python3 -c "import json; print(json.load(open('${report_dir}/targets.json'))[$idx]['name'])")"
    tkind="$(python3 -c "import json; print(json.load(open('${report_dir}/targets.json'))[$idx]['kind'])")"
    tsrc="$(python3 -c "import json; print(json.load(open('${report_dir}/targets.json'))[$idx]['src'])")"
    pct=$(( (idx * 85) / count + 5 ))
    emit_g "$pct" "正在掃描（$((idx + 1))/${count}）：${tname}"
    if [ "$tkind" = "container-tar" ]; then
      scan_archive_target "$tname" "$tsrc" "$raw_dir" "$engines" >/dev/null 2>&1
    elif [ "$tkind" = "local-host" ]; then
      collect_local_runtime "${raw_dir}/${tname}-runtime.json"
      if [[ "$engines" == *"trivy"* ]] && [ -x "${BIN_DIR}/trivy" ]; then
        "${BIN_DIR}/trivy" rootfs / --offline-scan --skip-db-update --format json --output "${raw_dir}/${tname}-trivy.json" -q >/dev/null 2>&1 || true
      fi
      if [[ "$engines" == *"grype"* ]] && [ -x "${BIN_DIR}/syft" ] && [ -x "${BIN_DIR}/grype" ]; then
        "${BIN_DIR}/syft" scan dir:/var/lib/dpkg -o "cyclonedx-json=${raw_dir}/${tname}.cdx.json" -q >/dev/null 2>&1 || true
        "${BIN_DIR}/grype" "sbom:${raw_dir}/${tname}.cdx.json" -o json --file "${raw_dir}/${tname}-grype.json" -q >/dev/null 2>&1 || true
      fi
    else
      scan_rootfs_target "$tname" "$tsrc" "$raw_dir" "$engines" >/dev/null 2>&1
    fi
    idx=$((idx + 1))
  done

  emit_g 92 "正在產生 5 頁籤 HTML 報告與逐台差異比較..."
  local rep_out
  rep_out="$(python3 "${PACK_DIR}/report_gen.py" report "$report_dir" "$EXC_FILE" "$REPORT_ROOT")"
  if [ -n "$summary_out" ]; then
    printf "%s\nREPORT_DIR=%s\n" "$rep_out" "$report_dir" > "$summary_out"
  else
    printf "%s\nREPORT_DIR=%s\n" "$rep_out" "$report_dir"
  fi
  emit_g 100 "掃描完成。"
}

menu_preview() {
  local new_port
  new_port="$(tui_input "設定網頁預覽 Port" "請輸入監聽埠號（建議使用 1024 以上）：" "$PREVIEW_PORT")"
  [ -n "$new_port" ] || return 0
  PREVIEW_PORT="$new_port"
  local ip
  ip="$(hostname -I 2>/dev/null | awk '{print $1}' || echo "<VM_IP>")"
  local msg="將在目前畫面啟動臨時網頁伺服器（按 Ctrl+C 結束）：\n\n目錄：${REPORT_ROOT}\n埠號：${PREVIEW_PORT}\n\n若需直接從區網連線，請先確認防火牆放行：\n  sudo ufw allow ${PREVIEW_PORT}/tcp\n（結束後移除：sudo ufw delete allow ${PREVIEW_PORT}/tcp）\n\n若從 Mac 透過 SSH 轉發，請在 Mac 執行：\n  ssh -L ${PREVIEW_PORT}:${ip}:${PREVIEW_PORT} <USER>@<HOST>\n\n然後瀏覽器開啟：\n  http://127.0.0.1:${PREVIEW_PORT}/"
  tui_msg "網頁預覽報告" "$msg" 21 76
  python3 -m http.server "$PREVIEW_PORT" --bind 0.0.0.0 -d "$REPORT_ROOT" || true
}

menu_scan() {
  local mode="" path_arg="" engines=""
  if [ -n "$TUI" ]; then
    local tsel
    tsel="$("$TUI" --title "選擇掃描標的" --menu "請選擇掃描類型：" 15 74 4 \
      "1" "離線採集資料夾（方向鍵瀏覽選取）" \
      "2" "Podman 容器映像 .tar 檔或資料夾" \
      "3" "本機（唯讀掃描）" \
      3>&1 1>&2 2>&3 || true)"
    case "$tsel" in
      1) mode="collected"; path_arg="$(browse_path dir "$PACK_DIR")" ;;
      2) mode="tar"; path_arg="$(browse_path tar "$PACK_DIR")" ;;
      3) mode="local"; path_arg="/" ;;
      *) return 0 ;;
    esac
    [ -n "$path_arg" ] || return 0
    engines="$("$TUI" --title "選擇掃描工具（空白鍵勾選）" --checklist \
      "請勾選這次要執行的工具（尚未安裝的會自動略過）：" 16 76 4 \
      "trivy" "Trivy — OS／容器／lockfile 快掃" ON \
      "grype" "Syft+Grype — SBOM、EPSS/Risk 與套件變化" ON \
      "osv"   "OSV-Scanner — Python/Node 相依與 API 查詢" ON \
      3>&1 1>&2 2>&3 || true)"
    [ -n "$engines" ] || return 0
    local sumf
    sumf="$(mktemp)"
    ( run_scan_job "$mode" "$path_arg" "$engines" true "$sumf" ) | "$TUI" --title "正在掃描（請稍候）" --gauge "準備掃描..." 9 74 0
    local result_txt
    result_txt="$(cat "$sumf")"
    rm -f "$sumf"
    if tui_yesno "掃描完成" "${result_txt}\n\n是否現在啟動網頁預覽？"; then
      menu_preview
    fi
  else
    echo "=== 開始掃描 ==="
    echo "  1) 離線採集資料夾  2) Podman .tar  3) 本機"
    read -r -p "選擇 [1-3]: " tsel
    case "$tsel" in
      1) mode="collected"; read -r -p "請輸入資料夾路徑: " path_arg ;;
      2) mode="tar"; read -r -p "請輸入 .tar 檔或資料夾路徑: " path_arg ;;
      3) mode="local"; path_arg="/" ;;
      *) return 0 ;;
    esac
    read -r -p "工具（預設 trivy grype osv）: " engines
    engines="${engines:-trivy grype osv}"
    run_scan_job "$mode" "$path_arg" "$engines" false ""
  fi
}

menu_reports() {
  local out=""
  if [ -z "$(ls -A "$REPORT_ROOT" 2>/dev/null || true)" ]; then
    out="目前還沒有掃描報告。"
  else
    out="$(ls -1dt "${REPORT_ROOT}"/* | head -n 12 | while read -r d; do
      if [ -f "${d}/report.html" ]; then
        echo "- ${d}/report.html"
      elif [ -f "${d}/diff.html" ]; then
        echo "- ${d}/diff.html"
      fi
    done)"
  fi
  tui_msg "最近報告清單" "${out:-尚無報告}"
}

menu_diff() {
  mapfile -t rdirs < <(ls -1d "${REPORT_ROOT}"/*/summary.json 2>/dev/null | sort || true)
  if [ "${#rdirs[@]}" -lt 2 ]; then
    tui_msg "無法比較" "至少需要 2 份含 summary.json 的報告才能比較。"
    return 0
  fi
  local bpath="" npath=""
  if [ -n "$TUI" ]; then
    local -a items=()
    local i=1
    for s in "${rdirs[@]}"; do
      items+=("$i" "$(basename "$(dirname "$s")")")
      i=$((i + 1))
    done
    local bidx nidx
    bidx="$("$TUI" --title "比較兩次報告 — 基準" --menu "選擇舊報告：" 18 70 10 "${items[@]}" 3>&1 1>&2 2>&3 || true)"
    [ -n "$bidx" ] || return 0
    nidx="$("$TUI" --title "比較兩次報告 — 最新" --menu "選擇新報告：" 18 70 10 "${items[@]}" 3>&1 1>&2 2>&3 || true)"
    [ -n "$nidx" ] || return 0
    bpath="${rdirs[$((bidx-1))]}"
    npath="${rdirs[$((nidx-1))]}"
  else
    local i=1
    for s in "${rdirs[@]}"; do echo "  ${i}) $(basename "$(dirname "$s")")"; i=$((i + 1)); done
    read -r -p "選擇基準報告編號: " bidx
    read -r -p "選擇新報告編號: " nidx
    bpath="${rdirs[$((bidx-1))]}"
    npath="${rdirs[$((nidx-1))]}"
  fi
  local out_dir="${REPORT_ROOT}/diff-$(date +%Y%m%d-%H%M%S)"
  local res
  res="$(python3 "${PACK_DIR}/report_gen.py" diff "$bpath" "$npath" "$out_dir")"
  tui_msg "差異報告已產生" "$res"
}

menu_exceptions() {
  local xsel=""
  if [ -n "$TUI" ]; then
    xsel="$("$TUI" --title "例外與風險接受清單" --menu "檔案：${EXC_FILE}" 14 74 3 \
      "1" "檢視目前例外" \
      "2" "新增一筆例外" \
      "3" "清空所有例外" \
      3>&1 1>&2 2>&3 || true)"
  else
    echo "1) 檢視  2) 新增  3) 清空"
    read -r -p "選擇 [1-3]: " xsel
  fi
  case "$xsel" in
    1) tui_msg "目前例外清單" "$(cat "$EXC_FILE")" ;;
    2)
      local xid xtgt xpkg xrsn xexp
      xid="$(tui_input "新增例外" "CVE／編號（必填）：" "")"
      [ -n "$xid" ] || return 0
      xtgt="$(tui_input "新增例外" "適用主機或映像（* 代表全部）：" "*")"
      xpkg="$(tui_input "新增例外" "適用套件（* 代表全部）：" "*")"
      xrsn="$(tui_input "新增例外" "理由：" "")"
      xexp="$(tui_input "新增例外" "到期日 YYYY-MM-DD（選填）：" "")"
      python3 - "$EXC_FILE" "$xid" "$xtgt" "$xpkg" "$xrsn" "$xexp" <<'PY'
import json, sys
fp, xid, xtgt, xpkg, xrsn, xexp = sys.argv[1:7]
d = json.load(open(fp))
d.setdefault("exceptions", []).append({"id": xid, "target": xtgt, "package": xpkg, "reason": xrsn, "expires": xexp})
json.dump(d, open(fp, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
PY
      tui_msg "已完成" "已新增例外：${xid}"
      ;;
    3)
      if tui_yesno "確認清空" "確定要清空所有例外紀錄？"; then
        printf '{"exceptions": []}\n' > "$EXC_FILE"
        tui_msg "已完成" "例外清單已清空。"
      fi
      ;;
  esac
}

menu_clean() {
  local csel=""
  if [ -n "$TUI" ]; then
    csel="$("$TUI" --title "清除暫存與報告" --menu "只會清理本工具目錄下的檔案：" 15 74 3 \
      "1" "暫存工作區 (${WORK_DIR})" \
      "2" "歷史報告 (${REPORT_ROOT})" \
      "3" "離線資料庫快取 (${CACHE_DIR})" \
      3>&1 1>&2 2>&3 || true)"
  else
    echo "1) 暫存 ${WORK_DIR}  2) 報告 ${REPORT_ROOT}  3) 快取 ${CACHE_DIR}"
    read -r -p "選擇 [1-3]: " csel
  fi
  local target=""
  case "$csel" in
    1) target="$WORK_DIR" ;;
    2) target="$REPORT_ROOT" ;;
    3) target="$CACHE_DIR" ;;
    *) return 0 ;;
  esac
  local sz
  sz="$(du -sh "$target" 2>/dev/null | awk '{print $1}' || echo "0")"
  if tui_yesno "確認刪除" "即將清空：${target}\n目前大小：${sz}\n\n確定刪除嗎？"; then
    rm -rf "${target:?}"/*
    tui_msg "已清除" "已清空 ${target}"
  fi
}

menu_about() {
  local info="ucss-pack v0.2.1（安裝目錄：${PACK_DIR}）\n\n官方公告：\n  https://canonical.com/blog/canonical-launches-the-ubuntu-certified-security-scanner-program\n\n三組工具公開說明：\n- Trivy（OS／容器／lockfile 快掃，DB 約 1.9G）：\n  https://trivy.dev/\n  https://github.com/aquasecurity/trivy\n\n- Syft + Grype（標準 SBOM、EPSS/Risk、OpenVEX，DB 約 4.1G）：\n  https://github.com/anchore/syft\n  https://github.com/anchore/grype\n\n- OSV-Scanner（Python／Node 相依與修復建議，約 253M）：\n  https://google.github.io/osv-scanner/\n  https://github.com/google/osv-scanner"
  tui_msg "工具說明與官方連結" "$info" 22 78
}

main_menu() {
  while true; do
    local choice=""
    if [ -n "$TUI" ]; then
      choice="$("$TUI" --title "ucss-pack v0.2.1" --menu "專案路徑：${PACK_DIR}" 20 76 9 \
        "1" "安裝／更新掃描工具（可勾選）" \
        "2" "開始掃描（瀏覽選取資料夾或 .tar）" \
        "3" "查看最近報告清單" \
        "4" "啟動網頁預覽（可自訂 Port）" \
        "5" "手動比較兩份報告（Diff）" \
        "6" "管理例外／風險接受清單" \
        "7" "清除暫存、報告或快取" \
        "8" "工具說明與官方連結" \
        "0" "離開" \
        3>&1 1>&2 2>&3 || echo "0")"
    else
      echo ""
      echo "=== ucss-pack v0.2.1（${PACK_DIR}）==="
      echo "  1) 安裝／更新掃描工具  2) 開始掃描  3) 報告清單  4) 網頁預覽"
      echo "  5) 手動比較 Diff       6) 例外清單  7) 清除暫存  8) 官方連結  0) 離開"
      read -r -p "請選擇 [0-8]: " choice
    fi
    case "$choice" in
      1) menu_update ;;
      2) menu_scan ;;
      3) menu_reports ;;
      4) menu_preview ;;
      5) menu_diff ;;
      6) menu_exceptions ;;
      7) menu_clean ;;
      8) menu_about ;;
      0) echo "Bye!"; exit 0 ;;
      *) ;;
    esac
  done
}

# Non-interactive hook for Cron / Systemd Timer
if [ "${1:-}" = "auto" ]; then
  case "${2:-}" in
    update) run_update_selected "${3:-trivy grype osv}" ;;
    scan) run_scan_job "${3:-collected}" "${4:-}" "${5:-trivy,grype,osv}" false "" ;;
    diff) python3 "${PACK_DIR}/report_gen.py" diff "$3" "$4" "$5" ;;
    *) echo "Unknown auto action" >&2; exit 1 ;;
  esac
  exit 0
fi

main_menu
