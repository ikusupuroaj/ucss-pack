#!/usr/bin/env bash
# ucss-pack v0.3.0
# Blue-background TUI (whiptail/dialog) kept visible during install/update/scan via --gauge.
# Dynamic paths relative to $PACK_DIR — works anywhere and as non-root user.
set -euo pipefail

VERSION="0.3.0"
PACK_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="${SCANPACK_BIN_DIR:-${PACK_DIR}/bin}"
CACHE_DIR="${SCANPACK_CACHE_DIR:-${PACK_DIR}/cache}"
REPORT_ROOT="${SCANPACK_REPORT_ROOT:-${PACK_DIR}/reports}"
EXC_DIR="${SCANPACK_EXC_DIR:-${PACK_DIR}/exceptions}"
EXC_FILE="${EXC_DIR}/ignore.json"
WORK_DIR="${SCANPACK_WORK_DIR:-${PACK_DIR}/work}"
COLLECTED_DIR="${SCANPACK_COLLECTED_DIR:-${PACK_DIR}/collected}"
IMAGES_DIR="${SCANPACK_IMAGES_DIR:-${PACK_DIR}/images}"
INVENTORY_DIR="${SCANPACK_INVENTORY_DIR:-${PACK_DIR}/inventory}"
INVENTORY_FILE="${SCANPACK_INVENTORY_FILE:-${INVENTORY_DIR}/hosts.json}"
PREVIEW_PORT="${SCANPACK_PREVIEW_PORT:-18473}"
UCSS_OFFLINE="${UCSS_OFFLINE:-0}"

export PACK_DIR UCSS_OFFLINE
export SCANPACK_CACHE_DIR="$CACHE_DIR"
export SCANPACK_REPORT_ROOT="$REPORT_ROOT"
export SCANPACK_COLLECTED_DIR="$COLLECTED_DIR"
export SCANPACK_INVENTORY_DIR="$INVENTORY_DIR"
export SCANPACK_INVENTORY_FILE="$INVENTORY_FILE"

mkdir -p "$BIN_DIR" "$CACHE_DIR" "$REPORT_ROOT" "$EXC_DIR" "$WORK_DIR" "$COLLECTED_DIR" "$IMAGES_DIR" "$INVENTORY_DIR"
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

tui_calc_height() {
  local rendered="$1" w="$2" min_h="${3:-8}" max_h="${4:-24}"
  python3 - "$rendered" "$w" "$min_h" "$max_h" <<'PY'
import sys, unicodedata
txt, w, min_h, max_h = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
inner = max(20, w - 6)
total = 0
for line in (txt.splitlines() or [""]):
    col = 0
    for ch in line:
        cw = 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
        if col + cw > inner:
            total += 1
            col = cw
        else:
            col += cw
    total += 1
h = max(min_h, min(max_h, total + 6))
print(f"{total} {h}")
PY
}

tui_msg() {
  local title="$1" text="$2" h="${3:-0}" w="${4:-76}" ok_btn="${5:-}"
  if [ -n "$TUI" ]; then
    local rendered vis_lines calc_h
    printf -v rendered '%b' "$text"
    read -r vis_lines calc_h < <(tui_calc_height "$rendered" "$w" 8 24)
    if [ "$h" -le 0 ] 2>/dev/null; then
      h="$calc_h"
    fi
    local -a opts=(--title "$title")
    if [ -n "$ok_btn" ]; then
      if [ "$TUI" = "dialog" ]; then
        opts+=(--ok-label "$ok_btn")
      else
        opts+=(--ok-button "$ok_btn")
      fi
    fi
    if [ "$((vis_lines + 6))" -gt "$h" ]; then
      opts+=(--scrolltext)
    fi
    "$TUI" "${opts[@]}" --msgbox -- "$rendered" "$h" "$w" || true
  else
    printf "\n[%s]\n%b\n" "$title" "$text"
  fi
}

tui_yesno() {
  local title="$1" text="$2" yes_btn="${3:-}" no_btn="${4:-}"
  if [ -n "$TUI" ]; then
    local rendered vis_lines h w=76
    printf -v rendered '%b' "$text"
    read -r vis_lines h < <(tui_calc_height "$rendered" "$w" 10 22)
    local -a opts=(--title "$title")
    if [ "$TUI" = "dialog" ]; then
      [ -n "$yes_btn" ] && opts+=(--yes-label "$yes_btn")
      [ -n "$no_btn" ] && opts+=(--no-label "$no_btn")
    else
      [ -n "$yes_btn" ] && opts+=(--yes-button "$yes_btn")
      [ -n "$no_btn" ] && opts+=(--no-button "$no_btn")
    fi
    if [ "$((vis_lines + 6))" -gt "$h" ]; then
      opts+=(--scrolltext)
    fi
    "$TUI" "${opts[@]}" --yesno -- "$rendered" "$h" "$w" || return 1
  else
    local ans=""
    printf "%b" "${text} [y/N]: "
    read -r ans
    [[ "$ans" == "y" || "$ans" == "Y" ]]
  fi
}

tui_input() {
  local title="$1" prompt="$2" default_val="${3:-}"
  if [ -n "$TUI" ]; then
    "$TUI" --title "$title" --inputbox -- "$prompt" 11 72 "$default_val" 3>&1 1>&2 2>&3 || true
  else
    local val=""
    read -r -p "${prompt} [${default_val}]: " val
    printf '%s' "${val:-$default_val}"
  fi
}

has_tool_trivy() { [ -x "${BIN_DIR}/trivy" ]; }
has_tool_grype() { [ -x "${BIN_DIR}/syft" ] && [ -x "${BIN_DIR}/grype" ]; }
has_tool_osv()   { [ -x "${BIN_DIR}/osv-scanner" ]; }

get_tool_version() {
  local tool="$1" ver=""
  if [ -x "${BIN_DIR}/${tool}" ]; then
    case "$tool" in
      trivy)
        ver="$("${BIN_DIR}/trivy" --version 2>/dev/null | awk '/^Version:/{print $2; exit}' || true)"
        ;;
      syft)
        ver="$("${BIN_DIR}/syft" --version 2>/dev/null | awk '/^Version:/{v=$2; exit} NR==1{v=$2} END{print v}' || true)"
        ;;
      grype)
        ver="$("${BIN_DIR}/grype" --version 2>/dev/null | awk '/^Version:/{v=$2; exit} NR==1{v=$2} END{print v}' || true)"
        ;;
      osv-scanner)
        ver="$("${BIN_DIR}/osv-scanner" --version 2>/dev/null | awk '/^osv-scanner version:/{print $3; exit} NR==1 && $2 ~ /^[0-9v]/{print $2; exit}' || true)"
        ;;
    esac
  fi
  ver="${ver#v}"
  if [ -n "$ver" ]; then
    printf '%s' "$ver"
  else
    printf '%s' "未安裝"
  fi
}

tool_versions_summary() {
  local tv sv gv ov
  tv="$(get_tool_version trivy)"
  sv="$(get_tool_version syft)"
  gv="$(get_tool_version grype)"
  ov="$(get_tool_version osv-scanner)"
  printf 'Trivy %s | Syft %s | Grype %s | OSV %s' "$tv" "$sv" "$gv" "$ov"
}

write_tool_versions_json() {
  local out_json="$1"
  local tv sv gv ov
  tv="$(get_tool_version trivy)"
  sv="$(get_tool_version syft)"
  gv="$(get_tool_version grype)"
  ov="$(get_tool_version osv-scanner)"
  python3 - "$out_json" "$tv" "$sv" "$gv" "$ov" <<'PY'
import json, sys
out, tv, sv, gv, ov = sys.argv[1:6]
with open(out, "w", encoding="utf-8") as f:
    json.dump({"trivy": tv, "syft": sv, "grype": gv, "osv": ov}, f, ensure_ascii=False, indent=2)
PY
}

any_tool_installed() {
  has_tool_trivy || has_tool_grype || has_tool_osv
}

filter_installed_engines() {
  local raw="$1" out=""
  [[ "$raw" == *"trivy"* ]] && has_tool_trivy && out="${out} trivy"
  [[ "$raw" == *"grype"* ]] && has_tool_grype && out="${out} grype"
  [[ "$raw" == *"osv"* ]] && has_tool_osv && out="${out} osv"
  printf '%s' "${out# }"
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
    local idx=1 default_tag="0" newest_dir=""
    newest_dir="$(python3 - "$cur" <<'PY'
import os, sys
cur = sys.argv[1]
best_name, best_m = "", -1.0
try:
    with os.scandir(cur) as it:
        for e in it:
            if not e.name.startswith(".") and e.is_dir(follow_symlinks=True):
                try:
                    m = e.stat().st_mtime
                    if m > best_m:
                        best_m = m
                        best_name = e.name
                except OSError:
                    pass
except OSError:
    pass
print(best_name)
PY
)"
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
      if [ -n "$newest_dir" ] && [ "$base" = "$newest_dir" ]; then
        default_tag="$idx"
      fi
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
    choice="$(whiptail --title "選擇路徑（${cur}）" --default-item "$default_tag" --menu "用方向鍵移動，Enter 進入資料夾或選取：" 22 76 14 "${menu_args[@]}" 3>&1 1>&2 2>&3 || true)"
    [ -n "$choice" ] || return 0
    if [ "$choice" = "0" ]; then
      printf '%s' "$cur"
      return 0
    elif [ "$choice" = ".." ]; then
      cur="$(dirname "$cur")"
    else
      local off=0
      [ "$cur" != "/" ] && off=1
      local mapped="${keys[$((choice + off))]}"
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
  local cur_raw cur=""
  cur_raw="$(get_tool_version "$tool")"
  [ "$cur_raw" != "未安裝" ] && cur="$cur_raw"
  if [ "$cur" = "$latest_ver" ]; then
    echo "[略過] ${tool} 已是最新版（${cur}），跳過不下載。"
    return 0
  fi
  if [ -z "$cur" ]; then
    echo "[安裝] ${tool} ${latest_ver}"
  else
    echo "[更新] ${tool}：${cur} → ${latest_ver}"
  fi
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
    "${BIN_DIR}/grype" db update 2>&1 | awk '!/Vulnerability database updated to latest version!/' | log_out
    echo "[完成] Grype 資料庫已更新" | log_out
  fi
  if [[ "$selected" == *"osv"* ]]; then
    emit 88 "正在檢查／安裝 OSV-Scanner..."
    install_or_update_binary osv-scanner google/osv-scanner 2>&1 | log_out
    printf '[提醒] OSV-Scanner：Python/Node 自動更新輕量庫；\n       大型 OS SBOM 走 api.osv.dev。\n' | log_out
  fi
  emit 100 "安裝／更新完成。"
}

self_update_check() {
  if ! command -v git >/dev/null 2>&1 || [ ! -e "${PACK_DIR}/.git" ] || ! git -C "$PACK_DIR" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    echo "非 Git 安裝目錄，無法線上自我更新（離線環境請等待階段 3 離線更新包匯入功能）。"
    return 2
  fi
  local dirty
  dirty="$(git -C "$PACK_DIR" status --porcelain 2>/dev/null || true)"
  if [ -n "$dirty" ]; then
    printf "偵測到本地工作區有未提交變更，為避免覆蓋修改已中止自我更新：\n%s\n" "$dirty"
    return 3
  fi
  if ! git -C "$PACK_DIR" remote get-url origin >/dev/null 2>&1; then
    echo "尚未設定 Git remote origin，無法檢查遠端版本。"
    return 2
  fi
  local fetch_rc=0
  if command -v timeout >/dev/null 2>&1; then
    GIT_TERMINAL_PROMPT=0 timeout 20 git -C "$PACK_DIR" -c http.lowSpeedLimit=1000 -c http.lowSpeedTime=15 fetch origin main >/dev/null 2>&1 || fetch_rc=$?
  else
    GIT_TERMINAL_PROMPT=0 git -C "$PACK_DIR" -c http.lowSpeedLimit=1000 -c http.lowSpeedTime=15 fetch origin main >/dev/null 2>&1 || fetch_rc=$?
  fi
  if [ "$fetch_rc" -ne 0 ]; then
    echo "無法連線至遠端倉庫（origin/main），請確認網路連線或 Git 設定。"
    return 4
  fi
  local local_sha remote_sha behind
  local_sha="$(git -C "$PACK_DIR" rev-parse --short HEAD 2>/dev/null || echo unknown)"
  remote_sha="$(git -C "$PACK_DIR" rev-parse --short origin/main 2>/dev/null || echo unknown)"
  behind="$(git -C "$PACK_DIR" rev-list --count HEAD..origin/main 2>/dev/null || echo 0)"
  if [ "$behind" -eq 0 ] 2>/dev/null; then
    echo "已是最新版本（v${VERSION}，commit ${local_sha}）。"
    return 0
  fi
  local diff_log
  diff_log="$(git -C "$PACK_DIR" log --oneline -n 10 HEAD..origin/main 2>/dev/null || true)"
  printf "發現新版本！\n目前 commit：%s（v%s）\n遠端 commit：%s（落後 %s 筆提交）\n\n更新摘要：\n%s\n" \
    "$local_sha" "$VERSION" "$remote_sha" "$behind" "$diff_log"
  return 10
}

self_update_run() {
  local interactive="${1:-false}"
  local msg="" rc=0
  msg="$(self_update_check 2>&1)" || rc=$?
  if [ "$rc" -eq 0 ]; then
    if [ "$interactive" = true ]; then
      tui_msg "檢查自我更新" "$msg"
    else
      printf "%s\n" "$msg"
    fi
    return 0
  fi
  if [ "$rc" -ne 10 ]; then
    if [ "$interactive" = true ]; then
      tui_msg "無法自我更新" "$msg"
      return 0
    else
      printf "%s\n" "$msg" >&2
      return 1
    fi
  fi
  if [ "$interactive" = true ]; then
    if ! tui_yesno "發現 ucss-pack 新版本" "${msg}\n\n確定要立即執行 git pull --ff-only 更新嗎？" "立即更新" "取消"; then
      return 0
    fi
  else
    printf "%s\n" "$msg"
  fi
  local pull_out="" pull_rc=0
  pull_out="$(GIT_TERMINAL_PROMPT=0 git -C "$PACK_DIR" pull --ff-only origin main 2>&1)" || pull_rc=$?
  if [ "$pull_rc" -ne 0 ]; then
    local err="git pull --ff-only 失敗：\n${pull_out}"
    if [ "$interactive" = true ]; then
      tui_msg "更新失敗" "$err"
      return 0
    else
      printf "%b\n" "$err" >&2
      return 1
    fi
  fi
  chmod +x "${PACK_DIR}/scanpack.sh" "${PACK_DIR}/collector.py" "${PACK_DIR}/report_gen.py" 2>/dev/null || true
  if [ "$interactive" = true ]; then
    tui_msg "自我更新完成" "ucss-pack 已更新至最新版，即將重新載入主程式。\n\n${pull_out}"
    exec "$0"
  else
    printf "ucss-pack 已更新至最新版（commit %s）。\n" "$(git -C "$PACK_DIR" rev-parse --short HEAD 2>/dev/null || echo unknown)"
  fi
}

menu_update_tools() {
  local selected=""
  local tv sv gv ov
  tv="$(get_tool_version trivy)"
  sv="$(get_tool_version syft)"
  gv="$(get_tool_version grype)"
  ov="$(get_tool_version osv-scanner)"
  if [ -n "$TUI" ]; then
    selected="$("$TUI" --title "安裝／更新掃描工具（空白鍵勾選）" --checklist \
      "請勾選要安裝或更新的工具組（已是最新版會跳過不下載）：" 17 84 4 \
      "trivy" "Trivy（${tv}）：OS／容器／lockfile 快掃（DB 約 1.9G）" ON \
      "grype" "Syft ${sv}+Grype ${gv}：SBOM、EPSS/Risk（DB 約 4.1G）" ON \
      "osv"   "OSV-Scanner（${ov}）：Python/Node 相依（約 253M）" ON \
      3>&1 1>&2 2>&3 || true)"
    [ -n "$selected" ] || return 0
    local logf
    logf="$(mktemp)"
    ( run_update_selected "$selected" "$logf" ) | "$TUI" --title "正在安裝／更新（請稍候）" --gauge "準備中..." 9 74 0
    tui_msg "安裝／更新結果" "$(tail -n 25 "$logf")" 20 78
    rm -f "$logf"
  else
    echo "=== 工具適用場景 ==="
    echo "  trivy : Trivy（${tv}）— OS／容器／lockfile 快掃主力（DB 約 1.9G）"
    echo "  grype : Syft ${sv}+Grype ${gv} — 標準 SBOM、EPSS/Risk 與 OpenVEX（DB 約 4.1G）"
    echo "  osv   : OSV-Scanner（${ov}）— Python/Node 相依強項（約 253M）"
    read -r -p "請輸入要安裝的工具（空白分隔，例如 trivy grype osv）: " selected
    [ -n "$selected" ] || return 0
    run_update_selected "$selected"
  fi
}

menu_update() {
  local usel=""
  if [ -n "$TUI" ]; then
    usel="$("$TUI" --title "安裝／更新掃描工具與 ucss-pack" --menu "請選擇操作項目：" 14 76 2 \
      "1" "安裝／更新掃描工具（Trivy / Syft+Grype / OSV-Scanner）" \
      "2" "檢查並更新 ucss-pack 本身（git pull）" \
      3>&1 1>&2 2>&3 || true)"
  else
    echo "1) 安裝／更新掃描工具  2) 檢查並更新 ucss-pack 本身"
    read -r -p "選擇 [1-2]: " usel
  fi
  case "$usel" in
    1) menu_update_tools ;;
    2) self_update_run true ;;
    *) return 0 ;;
  esac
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
reboot = (
    os.path.exists(os.path.join(src, "var/run/reboot-required"))
    or os.path.exists(os.path.join(src, "meta/reboot-required"))
    or os.path.exists(os.path.join(src, "meta/reboot_required"))
)
lp = "未提供（離線採集）"
lp_file = os.path.join(src, "meta/livepatch")
if os.path.exists(lp_file):
    lp_txt = open(lp_file, errors="replace").read().strip()
    if lp_txt:
        lp = lp_txt.splitlines()[0][:80]
host_info = {}
for hpath in (os.path.join(src, "meta/host_info.json"), os.path.join(src, "host_info.json")):
    if os.path.isfile(hpath):
        try:
            loaded_hi = json.load(open(hpath, encoding="utf-8", errors="replace"))
            if isinstance(loaded_hi, dict):
                host_info = loaded_hi
                break
        except Exception:
            pass
raw_port = host_info.get("port")
try:
    host_port = int(raw_port) if raw_port not in (None, "") else None
except (TypeError, ValueError):
    host_port = None
data = {
    "target_uid": target_uid,
    "os_pretty": os_pretty,
    "kernel_running": kver,
    "reboot_required": reboot,
    "reboot_pkgs": [],
    "livepatch": lp,
    "eol": ("20.04" in os_pretty),
    "eol_note": "已過標準支援，建議規劃升級或評估 Ubuntu Pro ESM" if "20.04" in os_pretty else "",
    "modules": mods,
    "host_owner": str(host_info.get("owner") or "").strip(),
    "host_addr": str(host_info.get("host") or "").strip(),
    "host_port": host_port,
    "host_user": str(host_info.get("user") or "").strip(),
    "host_notes": str(host_info.get("notes") or "").strip(),
}
json.dump(data, open(out, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
PY
}

scan_rootfs_target() {
  local name="$1" src_dir="$2" raw_dir="$3" engines="$4"
  collect_dir_runtime "$src_dir" "${raw_dir}/${name}-runtime.json"
  if [ -f "${src_dir}/meta/host_info.json" ]; then
    cp -f "${src_dir}/meta/host_info.json" "${raw_dir}/${name}-host_info.json" || true
  elif [ -f "${src_dir}/host_info.json" ]; then
    cp -f "${src_dir}/host_info.json" "${raw_dir}/${name}-host_info.json" || true
  fi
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
  engines="$(filter_installed_engines "$engines")"
  if [ -z "$engines" ]; then
    local err_msg="找不到任何已安裝的掃描工具（BIN_DIR=${BIN_DIR}），請先安裝工具後再掃描。"
    [ -n "$summary_out" ] && echo "$err_msg" > "$summary_out"
    echo "ERROR: ${err_msg}" >&2
    return 1
  fi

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
  write_tool_versions_json "${report_dir}/tool_versions.json"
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
  new_port="$(tui_input "設定網頁預覽／管理介面 Port" "請輸入監聽埠號（1024–65535）：" "$PREVIEW_PORT")"
  [ -n "$new_port" ] || return 0
  if ! [[ "$new_port" =~ ^[0-9]+$ ]] || [ "$new_port" -lt 1024 ] || [ "$new_port" -gt 65535 ]; then
    tui_msg "埠號格式錯誤" "請輸入 1024 至 65535 之間的數字埠號。"
    return 0
  fi
  PREVIEW_PORT="$new_port"
  local ip
  ip="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
  [ -n "$ip" ] || ip="<VM_IP>"
  local has_console=false
  [ -f "${PACK_DIR}/web_console.py" ] && has_console=true

  local bind_addr="127.0.0.1"
  if [ "$has_console" = true ]; then
    local bsel=""
    if [ -n "$TUI" ]; then
      bsel="$("$TUI" --title "選擇監聽位址（Bind Address）" --menu "預設僅綁定本機 127.0.0.1（最安全）；若需區網直連或透過宿主機 ssh -L 轉發請選 0.0.0.0：" 15 80 2 \
        "1" "127.0.0.1（預設，本機／SSH 轉發，免登入 Token）" \
        "2" "0.0.0.0（區網直連／LXD VM 經宿主機 ssh -L 轉發請選此項）" \
        3>&1 1>&2 2>&3 || true)"
      [ -n "$bsel" ] || return 0
    else
      echo "監聽位址選項："
      echo "  1) 127.0.0.1（預設，本機／SSH 轉發，免登入 Token）"
      echo "  2) 0.0.0.0（區網直連／LXD VM 經宿主機 ssh -L 轉發請選此項）"
      read -r -p "請選擇 [1-2，預設 1]: " bsel
      bsel="${bsel:-1}"
    fi
    if [ "$bsel" = "2" ]; then
      bind_addr="0.0.0.0"
    fi
  fi

  local msg=""
  if [ "$has_console" = false ]; then
    msg="狀態：網頁預覽伺服器運行中\n目錄：${REPORT_ROOT}\n埠號：${PREVIEW_PORT}\n\n若需直接從區網連線，請先確認防火牆放行：\n  sudo ufw allow ${PREVIEW_PORT}/tcp\n（結束後移除：sudo ufw delete allow ${PREVIEW_PORT}/tcp）\n\n若從 Mac 透過 SSH 轉發，請在 Mac 執行：\n  ssh -L ${PREVIEW_PORT}:${ip}:${PREVIEW_PORT} <USER>@<HOST>\n\n然後瀏覽器開啟：\n  http://127.0.0.1:${PREVIEW_PORT}/"
  fi

  if [ -n "$TUI" ]; then
    local srv_pid="" console_log=""
    cleanup_preview() {
      if [ -n "${srv_pid:-}" ] && kill -0 "$srv_pid" 2>/dev/null; then
        kill "$srv_pid" 2>/dev/null || true
        wait "$srv_pid" 2>/dev/null || true
      fi
      [ -n "${console_log:-}" ] && rm -f "$console_log" 2>/dev/null || true
      srv_pid=""
      console_log=""
    }
    if [ "$has_console" = true ]; then
      console_log="$(mktemp)"
      chmod 600 "$console_log" 2>/dev/null || true
      python3 "${PACK_DIR}/web_console.py" --bind "$bind_addr" --port "$PREVIEW_PORT" >"$console_log" 2>&1 &
      srv_pid=$!
      local i=0 ready=false
      while [ "$i" -lt 20 ]; do
        if ! kill -0 "$srv_pid" 2>/dev/null; then
          break
        fi
        if grep -q "已啟動" "$console_log" 2>/dev/null; then
          if [ "$bind_addr" = "127.0.0.1" ] || grep -q "^ACCESS_TOKEN=" "$console_log" 2>/dev/null; then
            ready=true
            break
          fi
        fi
        sleep 0.1
        i=$((i + 1))
      done
      if ! kill -0 "$srv_pid" 2>/dev/null; then
        local err_txt
        err_txt="$(cat "$console_log" 2>/dev/null || true)"
        cleanup_preview
        tui_msg "啟動失敗" "無法於 ${bind_addr}:${PREVIEW_PORT} 啟動 Web Console：\n${err_txt}"
        return 0
      fi
      if [ "$bind_addr" = "0.0.0.0" ]; then
        local access_tok
        access_tok="$(awk -F= '/^ACCESS_TOKEN=/{print $2; exit}' "$console_log" 2>/dev/null || true)"
        [ -n "$access_tok" ] || access_tok="（請查看啟動日誌）"
        msg="狀態：Web Console 管理介面運行中（對外綁定 0.0.0.0）\n區網網址：http://${ip}:${PREVIEW_PORT}/\n一次性存取 Token：${access_tok}\n\n若從本機電腦透過宿主機 SSH 轉發（如 LXD VM 情境），請在本機執行：\n  ssh -L ${PREVIEW_PORT}:${ip}:${PREVIEW_PORT} <USER>@<HOST>\n瀏覽器開啟：\n  http://127.0.0.1:${PREVIEW_PORT}/\n\n若直接從區網連線但無法開啟，請確認防火牆放行：\n  sudo ufw allow ${PREVIEW_PORT}/tcp\n（結束後移除：sudo ufw delete allow ${PREVIEW_PORT}/tcp）"
      else
        msg="狀態：Web Console 管理介面運行中（僅限本機 127.0.0.1）\n埠號：${PREVIEW_PORT}\n\n若從本機電腦透過 SSH 轉發，請執行：\n  ssh -L ${PREVIEW_PORT}:127.0.0.1:${PREVIEW_PORT} <USER>@<HOST>\n\n然後瀏覽器開啟：\n  http://127.0.0.1:${PREVIEW_PORT}/"
      fi
    else
      python3 -m http.server "$PREVIEW_PORT" --bind 0.0.0.0 -d "$REPORT_ROOT" >/dev/null 2>&1 &
      srv_pid=$!
      sleep 0.3
      if ! kill -0 "$srv_pid" 2>/dev/null; then
        wait "$srv_pid" 2>/dev/null || true
        tui_msg "啟動失敗" "無法在埠號 ${PREVIEW_PORT} 啟動網頁伺服器（可能埠號已被佔用）。"
        return 0
      fi
    fi
    trap cleanup_preview EXIT INT TERM
    local rendered
    printf -v rendered '%b' "$msg"
    "$TUI" --title "網頁預覽／管理介面運行中" --ok-button "停止服務並返回" --msgbox -- "$rendered" 24 80 || true
    cleanup_preview
    trap - EXIT INT TERM
  else
    if [ "$has_console" = true ]; then
      if [ "$bind_addr" = "0.0.0.0" ]; then
        printf "\n[Web Console 管理介面（0.0.0.0:%s，按 Ctrl+C 停止）]\n" "$PREVIEW_PORT"
        printf "區網網址：http://%s:%s/\n" "$ip" "$PREVIEW_PORT"
        printf "SSH 轉發指令：ssh -L %s:%s:%s <USER>@<HOST>\n瀏覽器開啟：http://127.0.0.1:%s/\n" "$PREVIEW_PORT" "$ip" "$PREVIEW_PORT" "$PREVIEW_PORT"
        printf "防火牆放行提醒：sudo ufw allow %s/tcp\n（結束後移除：sudo ufw delete allow %s/tcp）\n\n" "$PREVIEW_PORT" "$PREVIEW_PORT"
      else
        printf "\n[Web Console 管理介面（127.0.0.1:%s，按 Ctrl+C 停止）]\n" "$PREVIEW_PORT"
        printf "SSH 轉發指令：ssh -L %s:127.0.0.1:%s <USER>@<HOST>\n瀏覽器開啟：http://127.0.0.1:%s/\n\n" "$PREVIEW_PORT" "$PREVIEW_PORT" "$PREVIEW_PORT"
      fi
      python3 "${PACK_DIR}/web_console.py" --bind "$bind_addr" --port "$PREVIEW_PORT" || true
    else
      printf "\n[網頁預覽／管理介面（按 Ctrl+C 停止）]\n%b\n" "$msg"
      python3 -m http.server "$PREVIEW_PORT" --bind 0.0.0.0 -d "$REPORT_ROOT" || true
    fi
  fi
}

SELECTED_HOSTS_CSV=""
select_hosts_checklist() {
  local title="$1"
  SELECTED_HOSTS_CSV=""
  local list_json=""
  list_json="$(python3 "${PACK_DIR}/collector.py" list --json 2>/dev/null || true)"
  local items_tsv=""
  items_tsv="$(python3 - "$list_json" <<'PY'
import json, sys
try:
    data = json.loads(sys.argv[1])
except Exception:
    data = {}
hosts = data.get("hosts") or []
for h in hosts:
    alias = str(h.get("alias") or "").strip()
    if not alias:
        continue
    enabled = h.get("enabled", True)
    port = h.get("port", 22)
    if h.get("ssh_config_host"):
        target = f"{h['ssh_config_host']}:{port}"
    else:
        user = h.get("user") or ""
        host = h.get("host") or ""
        target = f"{user}@{host}:{port}".lstrip("@")
    jp = f" [via {h['proxy_jump']}]" if h.get("proxy_jump") else ""
    tag_note = "" if enabled else " [停用]"
    desc = f"{target}{jp}{tag_note}"
    st = "ON" if enabled else "OFF"
    print(f"{alias}\t{desc}\t{st}")
PY
)"
  if [ -z "$items_tsv" ]; then
    tui_msg "尚未新增主機" "目前主機清單為空，請先選擇「2) 新增主機」。"
    return 1
  fi
  local -a chk_args=()
  local a d s
  while IFS=$'\t' read -r a d s; do
    [ -n "$a" ] || continue
    chk_args+=("$a" "$d" "$s")
  done <<< "$items_tsv"

  local raw_sel="" rc=0
  raw_sel="$("$TUI" --title "$title" --checklist \
    "空白鍵勾選／取消，直接按 Enter 即全部執行：" 20 80 10 \
    "${chk_args[@]}" 3>&1 1>&2 2>&3)" || rc=$?
  if [ "$rc" -ne 0 ]; then
    return 1
  fi
  SELECTED_HOSTS_CSV="$(python3 - "$raw_sel" <<'PY'
import shlex, sys
try:
    tokens = shlex.split(sys.argv[1])
except Exception:
    tokens = sys.argv[1].replace('"', '').split()
print(",".join(t for t in tokens if t))
PY
)"
  if [ -z "$SELECTED_HOSTS_CSV" ]; then
    tui_msg "未勾選任何主機" "未勾選任何主機，已返回清單。"
    return 1
  fi
  return 0
}

menu_inventory() {
  while true; do
    local isel=""
    if [ -n "$TUI" ]; then
      isel="$("$TUI" --title "被掃描機器清單與 SSH 唯讀採集" --menu "清單檔案：${INVENTORY_FILE}\n（僅支援 SSH Key 驗證，遠端 100% 唯讀零寫入）" 17 78 6 \
        "1" "檢視主機清單" \
        "2" "新增主機（SSH Key / ProxyJump）" \
        "3" "刪除主機" \
        "4" "測試 SSH 連線" \
        "5" "執行 SSH 唯讀採集（並可接續掃描）" \
        "0" "返回主選單" \
        3>&1 1>&2 2>&3 || echo "0")"
    else
      echo ""
      echo "=== 被掃描機器清單與 SSH 採集（${INVENTORY_FILE}）==="
      echo "  1) 檢視清單  2) 新增主機  3) 刪除主機"
      echo "  4) 測試 SSH  5) 執行採集  0) 返回"
      read -r -p "選擇 [0-5]: " isel
    fi
    case "$isel" in
      0|"") return 0 ;;
      1)
        local list_out=""
        list_out="$(python3 "${PACK_DIR}/collector.py" list 2>&1 || true)"
        tui_msg "被掃描機器清單" "$list_out"
        ;;
      2)
        local halias hhost hcfg hport huser hkey hjump hos happ hnotes add_out="" add_rc=0
        halias="$(tui_input "新增主機（1/9）" "主機別名 alias（必填，僅允許英數字 . _ -）：" "")"
        [ -n "$halias" ] || continue
        hhost="$(tui_input "新增主機（2/9）" "IP 或 FQDN（若改用 ssh_config_host 可留空）：" "")"
        hcfg="$(tui_input "新增主機（3/9）" "ssh_config_host（選填，對應 ~/.ssh/config Host）：" "")"
        hport="$(tui_input "新增主機（4/9）" "SSH Port（1–65535，預設 22）：" "22")"
        hport="${hport:-22}"
        if ! [[ "$hport" =~ ^[0-9]+$ ]] || [ "$hport" -lt 1 ] || [ "$hport" -gt 65535 ]; then
          tui_msg "SSH Port 格式錯誤" "SSH Port 必須為 1 至 65535 之間的整數（收到：${hport}）。"
          continue
        fi
        huser="$(tui_input "新增主機（5/9）" "SSH 使用者名稱（例如 ubuntu / ucss / rocky）：" "ubuntu")"
        hkey="$(tui_input "新增主機（6/9）" "SSH 私鑰路徑（預設 ~/.ssh/id_ed25519）：" "~/.ssh/id_ed25519")"
        hjump="$(tui_input "新增主機（7/9）" "ProxyJump 跳板機（選填，例如 user@bastion）：" "")"
        hos="$(tui_input "新增主機（8/9）" "OS 類型（auto / debian / rhel / alpine）：" "auto")"
        happ="$(tui_input "新增主機（9/9）" "額外相依檔路徑（選填，逗號分隔絕對路徑）：" "")"
        hnotes="$(tui_input "備註（選填）" "主機用途說明：" "")"
        add_out="$(python3 "${PACK_DIR}/collector.py" add \
          --alias "$halias" \
          --host "$hhost" \
          --ssh-config-host "$hcfg" \
          --port "${hport:-22}" \
          --user "$huser" \
          --ssh-key-path "$hkey" \
          --proxy-jump "$hjump" \
          --os-family "${hos:-auto}" \
          --app-paths "$happ" \
          --notes "$hnotes" 2>&1)" || add_rc=$?
        if [ "$add_rc" -eq 0 ]; then
          tui_msg "新增成功" "$add_out"
        else
          tui_msg "新增失敗" "$add_out"
        fi
        ;;
      3)
        local del_alias del_out="" del_rc=0
        del_alias="$(tui_input "刪除主機" "請輸入要刪除的主機 alias 或 id：" "")"
        [ -n "$del_alias" ] || continue
        if tui_yesno "確認刪除主機" "確定要從清單移除「${del_alias}」嗎？（不會刪除已採集的 collected 資料）"; then
          del_out="$(python3 "${PACK_DIR}/collector.py" delete "$del_alias" 2>&1)" || del_rc=$?
          if [ "$del_rc" -eq 0 ]; then
            tui_msg "刪除成功" "$del_out"
          else
            tui_msg "刪除失敗" "$del_out"
          fi
        fi
        ;;
      4)
        local test_args=() test_out=""
        if [ -n "$TUI" ]; then
          select_hosts_checklist "測試 SSH 連線" || continue
          test_args+=(--hosts "$SELECTED_HOSTS_CSV")
        else
          local thosts=""
          read -r -p "指定主機別名（逗號分隔；留空代表全部啟用主機）：" thosts
          [ -n "$thosts" ] && test_args+=(--hosts "$thosts")
        fi
        test_out="$(python3 "${PACK_DIR}/collector.py" test "${test_args[@]}" 2>&1 || true)"
        tui_msg "SSH 連線測試結果" "$test_out"
        ;;
      5)
        local col_args=(--json) col_json="" col_rc=0
        if [ -n "$TUI" ]; then
          select_hosts_checklist "執行 SSH 唯讀採集" || continue
          col_args+=(--hosts "$SELECTED_HOSTS_CSV")
        else
          local chosts=""
          read -r -p "指定主機別名（逗號分隔；留空代表全部啟用主機）：" chosts
          [ -n "$chosts" ] && col_args+=(--hosts "$chosts")
        fi
        col_json="$(python3 "${PACK_DIR}/collector.py" collect "${col_args[@]}" 2>&1)" || col_rc=$?
        local parsed_info="" out_dir="" ok_cnt=0
        parsed_info="$(python3 - "$col_json" <<'PY'
import json, sys
raw = sys.argv[1]
try:
    d = json.loads(raw)
except Exception:
    print("ERR\t0\t")
    print(raw)
    sys.exit(0)
print(f"OK\t{d.get('success_count', 0)}\t{d.get('out_dir', '')}")
print(f"輸出目錄：{d.get('out_dir', '')}")
print(f"成功：{d.get('success_count', 0)} 台｜失敗：{d.get('failed_count', 0)} 台")
print("")
for r in d.get("results") or []:
    if r.get("ok"):
        print(f"[成功] {r.get('alias')}: os={r.get('os_detected')} files={r.get('files_count')} ({r.get('duration_ms')}ms)")
    else:
        print(f"[失敗] {r.get('alias')}: {r.get('error')}")
PY
)"
        local hdr_line body_txt
        hdr_line="$(printf '%s\n' "$parsed_info" | head -n 1)"
        body_txt="$(printf '%s\n' "$parsed_info" | tail -n +2)"
        ok_cnt="$(printf '%s' "$hdr_line" | awk -F'\t' '{print $2}')"
        out_dir="$(printf '%s' "$hdr_line" | awk -F'\t' '{print $3}')"
        if [ "${ok_cnt:-0}" -gt 0 ] 2>/dev/null && [ -n "$out_dir" ]; then
          if any_tool_installed && tui_yesno "採集完成" "${body_txt}\n\n採集目錄：\n  ${out_dir}\n\n是否立即掃描這次採集的結果？" "立即掃描" "返回清單"; then
            local avail_eng=""
            avail_eng="$(filter_installed_engines "trivy grype osv")"
            if [ -n "$TUI" ]; then
              local sumf scan_ok=true
              sumf="$(mktemp)"
              if ! ( run_scan_job "collected" "$out_dir" "$avail_eng" true "$sumf" ) | "$TUI" --title "正在掃描採集結果（請稍候）" --gauge "準備掃描..." 9 74 0; then
                scan_ok=false
              fi
              local result_txt
              result_txt="$(cat "$sumf" 2>/dev/null || true)"
              rm -f "$sumf"
              if [ "$scan_ok" = false ] || [[ "$result_txt" != *"REPORT_DIR="* ]]; then
                tui_msg "掃描未完成" "${result_txt:-掃描過程中發生錯誤。}"
              elif tui_yesno "掃描完成" "${result_txt}\n\n是否啟動網頁預覽／管理介面？" "啟動網頁介面" "返回"; then
                menu_preview
              fi
            else
              run_scan_job "collected" "$out_dir" "$avail_eng" false "" || true
            fi
          else
            [ -n "$TUI" ] && tui_msg "採集結果" "$body_txt" || printf "%s\n" "$body_txt"
          fi
        else
          tui_msg "採集未成功" "${body_txt:-$col_json}"
        fi
        ;;
    esac
  done
}

menu_scan() {
  if ! any_tool_installed; then
    tui_msg "尚未安裝掃描工具" "尚未安裝任何掃描工具，請先選擇「1) 安裝／更新掃描工具」後再開始掃描。"
    return 0
  fi

  local mode="" path_arg="" engines=""
  local trivy_st="OFF" grype_st="OFF" osv_st="OFF"
  local trivy_desc="Trivy（尚未安裝）— OS／容器／lockfile 快掃"
  local grype_desc="Syft+Grype（尚未安裝）— SBOM、EPSS/Risk 與套件變化"
  local osv_desc="OSV-Scanner（尚未安裝）— Python/Node 相依與 API 查詢"
  local avail_default=""
  if has_tool_trivy; then
    trivy_st="ON"
    trivy_desc="Trivy — OS／容器／lockfile 快掃"
    avail_default="${avail_default} trivy"
  fi
  if has_tool_grype; then
    grype_st="ON"
    grype_desc="Syft+Grype — SBOM、EPSS/Risk 與套件變化"
    avail_default="${avail_default} grype"
  fi
  if has_tool_osv; then
    osv_st="ON"
    if [ -x "${BIN_DIR}/syft" ]; then
      osv_desc="OSV-Scanner — Python/Node 相依與 API 查詢"
    else
      osv_desc="OSV-Scanner（掃資料夾需搭配 Syft）"
    fi
    avail_default="${avail_default} osv"
  fi
  avail_default="${avail_default# }"

  if [ -n "$TUI" ]; then
    local tsel
    tsel="$("$TUI" --title "選擇掃描標的" --menu "請選擇掃描類型：" 15 74 4 \
      "1" "離線採集資料夾（預設 ${COLLECTED_DIR##*/}）" \
      "2" "Podman 容器映像 .tar 檔或資料夾（預設 ${IMAGES_DIR##*/}）" \
      "3" "本機（唯讀掃描）" \
      3>&1 1>&2 2>&3 || true)"
    case "$tsel" in
      1) mode="collected"; path_arg="$(browse_path dir "$COLLECTED_DIR")" ;;
      2) mode="tar"; path_arg="$(browse_path tar "$IMAGES_DIR")" ;;
      3) mode="local"; path_arg="/" ;;
      *) return 0 ;;
    esac
    [ -n "$path_arg" ] || return 0
    engines="$("$TUI" --title "選擇掃描工具（空白鍵勾選）" --checklist \
      "請勾選這次要執行的工具（尚未安裝的項目不可用）：" 16 80 4 \
      "trivy" "$trivy_desc" "$trivy_st" \
      "grype" "$grype_desc" "$grype_st" \
      "osv"   "$osv_desc"   "$osv_st" \
      3>&1 1>&2 2>&3 || true)"
    [ -n "$engines" ] || return 0
    engines="$(filter_installed_engines "$engines")"
    if [ -z "$engines" ]; then
      tui_msg "未選取可用工具" "您勾選的工具均尚未安裝，請先選擇「1) 安裝／更新掃描工具」完成安裝。"
      return 0
    fi
    local sumf scan_ok=true
    sumf="$(mktemp)"
    if ! ( run_scan_job "$mode" "$path_arg" "$engines" true "$sumf" ) | "$TUI" --title "正在掃描（請稍候）" --gauge "準備掃描..." 9 74 0; then
      scan_ok=false
    fi
    local result_txt
    result_txt="$(cat "$sumf" 2>/dev/null || true)"
    rm -f "$sumf"
    if [ "$scan_ok" = false ] || [[ "$result_txt" != *"REPORT_DIR="* ]]; then
      tui_msg "掃描未完成" "${result_txt:-掃描過程中發生錯誤或找不到目標。}"
      return 0
    fi
    if tui_yesno "掃描完成" "${result_txt}\n\n是否現在啟動網頁預覽（使用本機 HTTP 檢視報告）？" "啟動網頁預覽" "返回主選單"; then
      menu_preview
    fi
  else
    echo "=== 開始掃描 ==="
    echo "  1) 離線採集資料夾  2) Podman .tar  3) 本機"
    read -r -p "選擇 [1-3]: " tsel
    case "$tsel" in
      1) mode="collected"; read -r -p "請輸入資料夾路徑 [${COLLECTED_DIR}]: " path_arg; path_arg="${path_arg:-$COLLECTED_DIR}" ;;
      2) mode="tar"; read -r -p "請輸入 .tar 檔或資料夾路徑 [${IMAGES_DIR}]: " path_arg; path_arg="${path_arg:-$IMAGES_DIR}" ;;
      3) mode="local"; path_arg="/" ;;
      *) return 0 ;;
    esac
    echo "已安裝可用工具：${avail_default}"
    [ -x "${BIN_DIR}/osv-scanner" ] && [ ! -x "${BIN_DIR}/syft" ] && echo "  提示：osv 掃描離線資料夾時需搭配 Syft"
    read -r -p "工具（預設 ${avail_default}）: " engines
    engines="$(filter_installed_engines "${engines:-$avail_default}")"
    if [ -z "$engines" ]; then
      echo "錯誤：所選工具均尚未安裝。"
      return 0
    fi
    run_scan_job "$mode" "$path_arg" "$engines" false "" || true
  fi
}

menu_reports() {
  local out="" count=0 d
  while IFS= read -r d; do
    d="${d%/}"
    [ -n "$d" ] || continue
    if [ -f "${d}/report.html" ]; then
      count=$((count + 1))
      out="${out}• ${d}/report.html\n"
    elif [ -f "${d}/diff.html" ]; then
      count=$((count + 1))
      out="${out}• ${d}/diff.html\n"
    fi
    [ "$count" -ge 12 ] && break
  done < <(ls -1dt "${REPORT_ROOT}"/*/ 2>/dev/null || true)
  if [ "$count" -eq 0 ]; then
    out="目前還沒有掃描報告。"
  fi
  tui_msg "最近報告清單" "$out"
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
    csel="$("$TUI" --title "清除暫存與報告" --menu "只會清理下列項目（collected 與 images 不受影響）：" 15 74 3 \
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

show_welcome() {
  local info="歡迎使用 ucss-pack v${VERSION}（安裝路徑：${PACK_DIR}）\n\n【免責宣告】\n• 本工具為社群整合腳本，非 Canonical 官方認證或背書產品。\n• 僅作唯讀弱點盤點與輔助參考，不會自動修補、重開機或卸載核心模組。\n• 掃描結果受漏洞資料庫更新時間影響，重要決策請搭配官方安全公告複核。\n\n【工具說明與官方連結】\nCanonical 公告：\n  https://canonical.com/blog/canonical-launches-the-ubuntu-certified-security-scanner-program\n\n• Trivy（OS／容器／相依檔快掃，DB 約 1.9G）：\n  https://trivy.dev/  |  https://github.com/aquasecurity/trivy\n• Syft + Grype（標準 SBOM、EPSS/Risk、OpenVEX，DB 約 4.1G）：\n  https://github.com/anchore/syft  |  https://github.com/anchore/grype\n• OSV-Scanner（Python／Node 相依與修復建議，約 253M）：\n  https://google.github.io/osv-scanner/  |  https://github.com/google/osv-scanner"
  tui_msg "免責宣告與工具說明" "$info" 24 82 "進入主選單"
}

main_menu() {
  show_welcome
  while true; do
    local choice="" ver_line=""
    ver_line="$(tool_versions_summary)"
    if [ -n "$TUI" ]; then
      local -a menu_opts=(--title "ucss-pack v${VERSION}")
      if [ "$TUI" = "dialog" ]; then
        menu_opts+=(--cancel-label "離開")
      else
        menu_opts+=(--cancel-button "離開")
      fi
      choice="$("$TUI" "${menu_opts[@]}" --menu "專案路徑：${PACK_DIR}\n工具版本：${ver_line}" 20 78 8 \
        "1" "安裝／更新掃描工具與 ucss-pack" \
        "2" "被掃描機器清單與 SSH 唯讀採集" \
        "3" "開始掃描（瀏覽選取資料夾或 .tar）" \
        "4" "查看最近報告清單" \
        "5" "啟動網頁預覽／管理介面（可自訂 Port）" \
        "6" "管理例外／風險接受清單" \
        "7" "清除暫存、報告或快取" \
        "0" "離開" \
        3>&1 1>&2 2>&3)" || choice="0"
    else
      echo ""
      echo "=== ucss-pack v${VERSION}（${PACK_DIR}）==="
      echo "工具版本：${ver_line}"
      echo "  1) 安裝／更新掃描工具與 ucss-pack  2) 被掃描機器清單與 SSH 採集"
      echo "  3) 開始掃描（資料夾 / .tar）       4) 查看最近報告清單"
      echo "  5) 啟動網頁預覽／管理介面          6) 管理例外清單"
      echo "  7) 清除暫存、報告或快取            0) 離開"
      read -r -p "請選擇 [0-7]: " choice
    fi
    case "$choice" in
      1) menu_update ;;
      2) menu_inventory ;;
      3) menu_scan ;;
      4) menu_reports ;;
      5) menu_preview ;;
      6) menu_exceptions ;;
      7) menu_clean ;;
      0|"") echo "Bye!"; exit 0 ;;
      *) ;;
    esac
  done
}

auto_status_json() {
  local tv sv gv ov
  tv="$(get_tool_version trivy)"
  sv="$(get_tool_version syft)"
  gv="$(get_tool_version grype)"
  ov="$(get_tool_version osv-scanner)"
  python3 - "$VERSION" "$PACK_DIR" "$BIN_DIR" "$CACHE_DIR" "$REPORT_ROOT" "$COLLECTED_DIR" "$IMAGES_DIR" "$WORK_DIR" "$INVENTORY_FILE" "$tv" "$sv" "$gv" "$ov" <<'PY'
import glob, json, os, subprocess, sys
(ver, pack_dir, bin_dir, cache_dir, report_root, collected_dir,
 images_dir, work_dir, inv_file, tv, sv, gv, ov) = sys.argv[1:14]

sys.path.insert(0, pack_dir)
import report_gen
import collector

git_commit = ""
git_dirty = False
if os.path.exists(os.path.join(pack_dir, ".git")):
    try:
        git_commit = subprocess.check_output(
            ["git", "-C", pack_dir, "rev-parse", "--short", "HEAD"],
            stderr=subprocess.DEVNULL, text=True
        ).strip()
        dirty_out = subprocess.check_output(
            ["git", "-C", pack_dir, "status", "--porcelain"],
            stderr=subprocess.DEVNULL, text=True
        ).strip()
        git_dirty = bool(dirty_out)
    except Exception:
        pass

def dir_size_bytes(path):
    total = 0
    if not os.path.isdir(path):
        return 0
    for dp, _dn, fns in os.walk(path):
        for fn in fns:
            try:
                total += os.path.getsize(os.path.join(dp, fn))
            except OSError:
                pass
    return total

def tool_obj(bin_name, ver_str, extra_bin=""):
    inst = os.path.isfile(os.path.join(bin_dir, bin_name)) and os.access(os.path.join(bin_dir, bin_name), os.X_OK)
    if extra_bin:
        inst = inst and os.path.isfile(os.path.join(bin_dir, extra_bin)) and os.access(os.path.join(bin_dir, extra_bin), os.X_OK)
    return {"installed": inst, "version": ver_str}

hosts_count = 0
try:
    hosts_count = len(collector.list_hosts(inv_file))
except Exception:
    hosts_count = 0

reports_count = len(glob.glob(os.path.join(report_root, "*", "summary.json")))

status = {
    "version": ver,
    "root_dir": pack_dir,
    "git_commit": git_commit,
    "git_dirty": git_dirty,
    "tools": {
        "trivy": tool_obj("trivy", tv),
        "syft": tool_obj("syft", sv),
        "grype": tool_obj("grype", gv, "syft"),
        "osv": tool_obj("osv-scanner", ov),
    },
    "db_metadata": report_gen.collect_db_metadata(cache_dir, pack_dir),
    "reports_count": reports_count,
    "hosts_count": hosts_count,
    "disk_usage": {
        "bin_bytes": dir_size_bytes(bin_dir),
        "cache_bytes": dir_size_bytes(cache_dir),
        "reports_bytes": dir_size_bytes(report_root),
        "collected_bytes": dir_size_bytes(collected_dir),
        "images_bytes": dir_size_bytes(images_dir),
        "work_bytes": dir_size_bytes(work_dir),
    },
}
print(json.dumps(status, ensure_ascii=False, indent=2))
PY
}

auto_clean_target() {
  local what="${1:-}" target=""
  case "$what" in
    work) target="$WORK_DIR" ;;
    reports) target="$REPORT_ROOT" ;;
    cache) target="$CACHE_DIR" ;;
    *)
      echo "ERROR: 無效的清理目標 '${what}'（僅允許 work、reports 或 cache）。" >&2
      return 1
      ;;
  esac
  if [ -d "$target" ]; then
    rm -rf "${target:?}"/*
  fi
  if [ "$what" = "cache" ]; then
    mkdir -p "$TRIVY_CACHE_DIR" "$GRYPE_DB_CACHE_DIR" "$OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"
  fi
  echo "CLEAN_OK: ${what} (${target})"
}

# Non-interactive hooks for Cron / Systemd Timer / Web Console
if [ "${1:-}" = "web" ]; then
  if [ -f "${PACK_DIR}/web_console.py" ]; then
    exec python3 "${PACK_DIR}/web_console.py" "${@:2}"
  else
    echo "ERROR: 找不到 ${PACK_DIR}/web_console.py（將於 Sprint 2B 提供）。請暫時使用互動選單「5) 啟動網頁預覽／管理介面」。" >&2
    exit 1
  fi
fi

if [ "${1:-}" = "auto" ]; then
  case "${2:-}" in
    status)
      auto_status_json
      ;;
    self-update)
      if [ "${3:-}" = "--check" ]; then
        chk_rc=0
        chk_msg="$(self_update_check 2>&1)" || chk_rc=$?
        printf "%s\n" "$chk_msg"
        [ "$chk_rc" -eq 0 ] || [ "$chk_rc" -eq 10 ]
      else
        self_update_run false
      fi
      ;;
    update)
      upd_sel="${3:-trivy grype osv}"
      run_update_selected "${upd_sel//,/ }"
      ;;
    collect)
      python3 "${PACK_DIR}/collector.py" collect "${@:3}"
      ;;
    scan)
      s_mode="${3:-collected}"
      s_path="${4:-}"
      s_engines="trivy,grype,osv"
      for arg in "${@:5}"; do
        if [ "$arg" = "--offline" ]; then
          export UCSS_OFFLINE=1
        else
          s_engines="$arg"
        fi
      done
      run_scan_job "$s_mode" "$s_path" "$s_engines" false ""
      ;;
    diff)
      d_base="${3:-}"
      d_new="${4:-}"
      d_out="${5:-${REPORT_ROOT}/diff-$(date +%Y%m%d-%H%M%S)}"
      python3 "${PACK_DIR}/report_gen.py" diff "$d_base" "$d_new" "$d_out"
      ;;
    clean)
      auto_clean_target "${3:-}"
      ;;
    *)
      echo "Unknown auto action: ${2:-}" >&2
      exit 1
      ;;
  esac
  exit 0
fi

main_menu
