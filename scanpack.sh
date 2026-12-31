#!/usr/bin/env bash
# ucss-pack v0.3.9
# Blue-background TUI (whiptail/dialog) kept visible during install/update/scan via --gauge.
# Dynamic paths relative to $PACK_DIR — works anywhere and as non-root user.
set -euo pipefail

VERSION="0.3.9"
SKIP_WELCOME=0
_TEMP_PATHS=()
cleanup_temps() {
  local p
  for p in "${_TEMP_PATHS[@]:-}"; do
    [ -n "$p" ] && rm -rf "$p" 2>/dev/null || true
  done
}
OSV_SLIM_DIR=""
osv_slim_cleanup() {
  [ -z "$OSV_SLIM_DIR" ] || rm -rf "$OSV_SLIM_DIR" 2>/dev/null || true
  OSV_SLIM_DIR=""
}
restore_default_traps() {
  trap 'osv_slim_cleanup; cleanup_temps' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  trap 'exit 129' HUP
}
restore_default_traps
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
export UCSS_UBUNTU_DB="${UCSS_UBUNTU_DB:-${CACHE_DIR}/ubuntu/status.sqlite}"
export GRYPE_DB_AUTO_UPDATE=false
mkdir -p "$TRIVY_CACHE_DIR" "$GRYPE_DB_CACHE_DIR" "$OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY" "${CACHE_DIR}/ubuntu"

# ---- 離線模式 ----
# 唯一的判斷點；接受值同 report_gen.get_scan_mode（--offline 與網頁勾選都是設 UCSS_OFFLINE=1）
is_offline() {
  local v="${UCSS_OFFLINE:-}"
  v="${v#"${v%%[![:space:]]*}"}"
  v="${v%"${v##*[![:space:]]}"}"
  case "$(printf '%s' "$v" | tr '[:upper:]' '[:lower:]')" in
    1|true|yes|offline) return 0 ;;
    *) return 1 ;;
  esac
}

# 第一層：各工具自己的離線設定
offline_env_apply() {
  export SYFT_CHECK_FOR_APP_UPDATE=false
  export GRYPE_CHECK_FOR_APP_UPDATE=false
  export GRYPE_DB_AUTO_UPDATE=false
  export GRYPE_EXTERNAL_SOURCES_ENABLE=false
  export GRYPE_DB_VALIDATE_AGE=false
}
if is_offline; then
  offline_env_apply
else
  # 寫錯值時不可默默變成線上掃描
  case "$(printf '%s' "${UCSS_OFFLINE:-}" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')" in
    ""|0|false|no|off|online) ;;
    *)
      echo "ERROR: 看不懂 UCSS_OFFLINE='${UCSS_OFFLINE}'。離線請設 1，線上請設 0 或取消設定。已停止，未執行任何動作。" >&2
      exit 2
      ;;
  esac
fi

mode_label() {
  if is_offline; then echo "離線（不連網）"; else echo "線上（OSV 會把套件清單送到 api.osv.dev 查詢）"; fi
}

refuse_if_offline() {
  is_offline || return 0
  echo "目前是離線模式（UCSS_OFFLINE），不執行需要連網的「$1」。請取消 UCSS_OFFLINE 後在可連網的環境執行。" >&2
  return 1
}

# 第二層：攔截代理。起不來就回傳失敗，呼叫端必須中止掃描（不可退回連網）。
GUARD_PID=""
offline_guard_start() {
  local raw_dir="$1" port_file="$1/.offline_guard.port" i=0 port="" url
  python3 "${PACK_DIR}/offline_guard.py" "${raw_dir}/offline_guard.json" "$port_file" \
    </dev/null >/dev/null 2>"${raw_dir}/offline_guard.err.log" &
  GUARD_PID=$!
  trap 'offline_guard_stop; osv_slim_cleanup; cleanup_temps' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  trap 'exit 129' HUP
  while [ "$i" -lt 100 ] && [ ! -s "$port_file" ] && kill -0 "$GUARD_PID" 2>/dev/null; do
    sleep 0.1
    i=$((i + 1))
  done
  [ -s "$port_file" ] && port="$(cat "$port_file")"
  rm -f "$port_file"
  if [ -z "$port" ] || ! kill -0 "$GUARD_PID" 2>/dev/null; then
    cat "${raw_dir}/offline_guard.err.log" >&2 2>/dev/null || true
    offline_guard_stop
    return 1
  fi
  rm -f "${raw_dir}/offline_guard.err.log"
  url="http://127.0.0.1:${port}"
  export HTTP_PROXY="$url" HTTPS_PROXY="$url" ALL_PROXY="$url"
  export http_proxy="$url" https_proxy="$url" all_proxy="$url"
  export NO_PROXY="" no_proxy=""
}

# 代理環境變數刻意不還原：離線工作階段內之後的對外連線一樣失敗
offline_guard_stop() {
  if [ -n "$GUARD_PID" ]; then
    kill "$GUARD_PID" 2>/dev/null || true
    wait "$GUARD_PID" 2>/dev/null || true
    GUARD_PID=""
  fi
  restore_default_traps
}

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
  local default_no=false
  if [ "${1:-}" = "--defaultno" ]; then
    default_no=true
    shift
  fi
  local title="$1" text="$2" yes_btn="${3:-}" no_btn="${4:-}"
  if [ -n "$TUI" ]; then
    local rendered vis_lines h w=76
    printf -v rendered '%b' "$text"
    read -r vis_lines h < <(tui_calc_height "$rendered" "$w" 10 22)
    local -a opts=(--title "$title")
    [ "$default_no" = true ] && opts+=(--defaultno)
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
    read -r ans || return 1
    [[ "$ans" == "y" || "$ans" == "Y" ]]
  fi
}

tui_input() {
  local title="$1" prompt="$2" default_val="${3:-}"
  if [ -n "$TUI" ]; then
    local val="" rc=0
    val="$("$TUI" --title "$title" --inputbox -- "$prompt" 11 72 "$default_val" 3>&1 1>&2 2>&3)" || rc=$?
    [ "$rc" -eq 0 ] || return "$rc"
    printf '%s' "$val"
  else
    local val=""
    read -r -p "${prompt} [${default_val}]: " val || return 1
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

normalize_engines_csv() {
  local raw="${1:-}"
  local cleaned tok
  cleaned="${raw//\"/ }"
  cleaned="${cleaned#"${cleaned%%[![:space:]]*}"}"
  cleaned="${cleaned%"${cleaned##*[![:space:]]}"}"
  [ -n "$cleaned" ] || return 1
  # Reject explicit empty comma items such as ",trivy", "trivy,", or "trivy,,grype"
  if [[ "$cleaned" == ,* ]] || [[ "$cleaned" == *, ]] || [[ "$cleaned" == *,,* ]]; then
    return 1
  fi
  cleaned="${cleaned//,/ }"
  local -a parts=() out=()
  read -r -a parts <<< "$cleaned"
  [ "${#parts[@]}" -gt 0 ] || return 1
  for tok in "${parts[@]}"; do
    case "$tok" in
      trivy|grype|osv)
        local seen=false existing
        for existing in "${out[@]:-}"; do
          if [ "$existing" = "$tok" ]; then
            seen=true
            break
          fi
        done
        [ "$seen" = true ] || out+=("$tok")
        ;;
      *)
        return 1
        ;;
    esac
  done
  local IFS=','
  printf '%s' "${out[*]}"
}

engine_selected() {
  local raw="${1:-}" target="${2:-}"
  local cleaned
  cleaned="${raw//\"/ }"
  cleaned="${cleaned//,/ }"
  local tok
  for tok in $cleaned; do
    if [ "$tok" = "$target" ]; then
      return 0
    fi
  done
  return 1
}

filter_installed_engines() {
  local raw="$1" out=""
  engine_selected "$raw" "trivy" && has_tool_trivy && out="${out} trivy"
  engine_selected "$raw" "grype" && has_tool_grype && out="${out} grype"
  engine_selected "$raw" "osv" && has_tool_osv && out="${out} osv"
  printf '%s' "${out# }"
}

# Clean blue TUI path browser — starts at $PACK_DIR, hides internal tags via clean numbers
browse_path() {
  local mode="$1" start_dir="${2:-$PACK_DIR}"
  local cur="$start_dir"
  [ -d "$cur" ] || cur="$HOME"
  if [ -z "$TUI" ]; then
    local p=""
    read -r -p "請輸入路徑 [${cur}]: " p || true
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
      if [ "$mode" = "dir" ] && { [ -f "${entry}/meta/uname_r" ] || [ -f "${entry}/etc/os-release" ]; }; then
        keys+=("HOSTDIR:${base}")
        menu_args+=("${idx}" "[主機資料] ${base}/")
      else
        keys+=("DIR:${base}")
        menu_args+=("${idx}" "[資料夾] ${base}/")
      fi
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
      if [[ "$mapped" == HOSTDIR:* ]]; then
        local hname="${mapped#HOSTDIR:}"
        tui_msg "單台主機採集目錄" "「${hname}/」是單台主機的採集資料（偵測到 meta/uname_r 或 etc/os-release），\n無法再往下進入以免把 etc/、var/ 誤當成主機。\n\n請停留在目前批次目錄（${cur}）並選取「0 ✓ 選取目前資料夾」。"
      elif [[ "$mapped" == DIR:* ]]; then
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
  local raw="" rc=0
  raw="$(curl --connect-timeout 15 --max-time 300 -fsSL "https://api.github.com/repos/${repo}/releases/latest")" || rc=$?
  if [ "$rc" -ne 0 ] || [ -z "$raw" ]; then
    return "${rc:-1}"
  fi
  printf '%s' "$raw" | python3 -c "import sys, json; tag = str(json.load(sys.stdin).get('tag_name') or '').strip(); print(tag); sys.exit(0 if tag else 1)"
}

install_or_update_binary() {
  local tool="$1" repo="$2"
  local latest="" gh_rc=0
  latest="$(gh_latest_tag "$repo")" || gh_rc=$?
  if [ "$gh_rc" -ne 0 ] || [ -z "$latest" ]; then
    echo "錯誤：無法取得 ${tool}（${repo}）最新版本資訊（exit ${gh_rc:-1}）" >&2
    return "${gh_rc:-1}"
  fi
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
  local tmp="" dl_rc=0 base=""
  tmp="$(mktemp -d)" || return 1
  _TEMP_PATHS+=("$tmp")
  base="https://github.com/${repo}/releases/download/${latest}"
  case "$tool" in
    trivy)
      (cd "$tmp" && curl --connect-timeout 15 --max-time 300 -fsSLO "${base}/trivy_${latest_ver}_Linux-64bit.tar.gz" \
        && curl --connect-timeout 15 --max-time 300 -fsSLO "${base}/trivy_${latest_ver}_checksums.txt" \
        && sha256sum --check --ignore-missing "trivy_${latest_ver}_checksums.txt" >/dev/null \
        && tar -xzf "trivy_${latest_ver}_Linux-64bit.tar.gz" -C "$BIN_DIR" trivy) || dl_rc=$?
      ;;
    syft)
      (cd "$tmp" && curl --connect-timeout 15 --max-time 300 -fsSLO "${base}/syft_${latest_ver}_linux_amd64.tar.gz" \
        && curl --connect-timeout 15 --max-time 300 -fsSLO "${base}/syft_${latest_ver}_checksums.txt" \
        && sha256sum --check --ignore-missing "syft_${latest_ver}_checksums.txt" >/dev/null \
        && tar -xzf "syft_${latest_ver}_linux_amd64.tar.gz" -C "$BIN_DIR" syft) || dl_rc=$?
      ;;
    grype)
      (cd "$tmp" && curl --connect-timeout 15 --max-time 300 -fsSLO "${base}/grype_${latest_ver}_linux_amd64.tar.gz" \
        && curl --connect-timeout 15 --max-time 300 -fsSLO "${base}/grype_${latest_ver}_checksums.txt" \
        && sha256sum --check --ignore-missing "grype_${latest_ver}_checksums.txt" >/dev/null \
        && tar -xzf "grype_${latest_ver}_linux_amd64.tar.gz" -C "$BIN_DIR" grype) || dl_rc=$?
      ;;
    osv-scanner)
      (cd "$tmp" && curl --connect-timeout 15 --max-time 300 -fsSLO "${base}/osv-scanner_linux_amd64" \
        && curl --connect-timeout 15 --max-time 300 -fsSLO "${base}/osv-scanner_SHA256SUMS" \
        && awk '$2=="osv-scanner_linux_amd64"{print; found=1} END{exit !found}' osv-scanner_SHA256SUMS | sha256sum -c - >/dev/null \
        && mv -f osv-scanner_linux_amd64 "${BIN_DIR}/osv-scanner" \
        && chmod +x "${BIN_DIR}/osv-scanner") || dl_rc=$?
      ;;
  esac
  rm -rf "$tmp"
  if [ "$dl_rc" -ne 0 ]; then
    echo "錯誤：${tool} ${latest_ver} 下載、校驗或解壓縮失敗（exit ${dl_rc}）" >&2
    return "$dl_rc"
  fi
  if ! chmod +x "${BIN_DIR}/${tool}"; then
    echo "錯誤：無法設定 ${BIN_DIR}/${tool} 執行權限" >&2
    return 1
  fi
  echo "[完成] ${tool} ${latest_ver}（SHA256 驗證通過）"
}

_RUN_UPDATE_OSV_ECOS=()

run_update_selected() {
  local selected="$1" log_file="${2:-}"
  refuse_if_offline "安裝／更新工具與資料庫" || return 1
  local -a osv_ecos=()
  if [ "${#_RUN_UPDATE_OSV_ECOS[@]}" -gt 0 ]; then
    osv_ecos=("${_RUN_UPDATE_OSV_ECOS[@]}")
    _RUN_UPDATE_OSV_ECOS=()
  fi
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
  log_line() {
    local line="$1"
    if [ "$write_log" = true ]; then
      printf '%s\n' "$line" >> "$log_file"
    else
      printf '%s\n' "$line"
    fi
  }
  run_upd_cmd() {
    local rc=0
    if [ "$write_log" = true ]; then
      "$@" >>"$log_file" 2>&1 || rc=$?
    else
      "$@" 2>&1 || rc=$?
    fi
    return "$rc"
  }
  local want_trivy=false want_grype=false want_osv=false want_osv_db=false
  local _tok _cleaned="${selected//\"/ }"
  for _tok in ${_cleaned//,/ }; do
    case "$_tok" in
      trivy) want_trivy=true ;;
      grype) want_grype=true ;;
      osv) want_osv=true ;;
      osv-db) want_osv_db=true ;;
    esac
  done
  local -a ok_items=() fail_items=()
  local step_rc=0

  if [ "$want_trivy" = true ]; then
    emit 10 "正在檢查／安裝 Trivy..."
    step_rc=0
    run_upd_cmd install_or_update_binary trivy aquasecurity/trivy || step_rc=$?
    if [ "$step_rc" -eq 0 ]; then
      ok_items+=("Trivy 執行檔")
    else
      log_line "[失敗] Trivy 執行檔安裝／更新失敗（exit ${step_rc}）"
      fail_items+=("Trivy 執行檔（exit ${step_rc}）")
    fi

    emit 28 "正在更新 Trivy 主漏洞資料庫（約 1.9G）..."
    if [ -x "${BIN_DIR}/trivy" ]; then
      step_rc=0
      run_upd_cmd "${BIN_DIR}/trivy" image --download-db-only -q || step_rc=$?
      if [ "$step_rc" -eq 0 ]; then
        log_line "[完成] Trivy 主資料庫已更新"
        ok_items+=("Trivy 主資料庫")
      else
        log_line "[失敗] Trivy 主資料庫更新失敗（exit ${step_rc}）"
        fail_items+=("Trivy 主資料庫（exit ${step_rc}）")
      fi
    else
      log_line "[失敗] Trivy 主資料庫更新失敗（找不到 trivy 執行檔）"
      fail_items+=("Trivy 主資料庫（找不到執行檔）")
    fi

    emit 36 "正在更新 Trivy Java 漏洞資料庫..."
    if [ -x "${BIN_DIR}/trivy" ]; then
      step_rc=0
      run_upd_cmd "${BIN_DIR}/trivy" image --download-java-db-only --cache-dir "${CACHE_DIR}/trivy" -q || step_rc=$?
      if [ "$step_rc" -eq 0 ]; then
        log_line "[完成] Trivy Java 資料庫已更新"
        ok_items+=("Trivy Java 資料庫")
      else
        log_line "[失敗] Trivy Java 資料庫更新失敗（exit ${step_rc}）"
        fail_items+=("Trivy Java 資料庫（exit ${step_rc}）")
      fi
    else
      log_line "[失敗] Trivy Java 資料庫更新失敗（找不到 trivy 執行檔）"
      fail_items+=("Trivy Java 資料庫（找不到執行檔）")
    fi
  fi

  if [ "$want_grype" = true ]; then
    emit 45 "正在檢查／安裝 Syft..."
    step_rc=0
    run_upd_cmd install_or_update_binary syft anchore/syft || step_rc=$?
    if [ "$step_rc" -eq 0 ]; then
      ok_items+=("Syft 執行檔")
    else
      log_line "[失敗] Syft 執行檔安裝／更新失敗（exit ${step_rc}）"
      fail_items+=("Syft 執行檔（exit ${step_rc}）")
    fi

    emit 58 "正在檢查／安裝 Grype..."
    step_rc=0
    run_upd_cmd install_or_update_binary grype anchore/grype || step_rc=$?
    if [ "$step_rc" -eq 0 ]; then
      ok_items+=("Grype 執行檔")
    else
      log_line "[失敗] Grype 執行檔安裝／更新失敗（exit ${step_rc}）"
      fail_items+=("Grype 執行檔（exit ${step_rc}）")
    fi

    emit 72 "正在更新 Grype 漏洞資料庫（約 4.1G）..."
    if [ -x "${BIN_DIR}/grype" ]; then
      local grype_tmp=""
      step_rc=0
      grype_tmp="$(mktemp)" || grype_tmp=""
      if [ -n "$grype_tmp" ]; then
        "${BIN_DIR}/grype" db update >"$grype_tmp" 2>&1 || step_rc=$?
        if [ -s "$grype_tmp" ]; then
          if [ "$write_log" = true ]; then
            awk '!/Vulnerability database updated to latest version!/' "$grype_tmp" >>"$log_file" || true
          else
            awk '!/Vulnerability database updated to latest version!/' "$grype_tmp" || true
          fi
        fi
        rm -f "$grype_tmp"
      else
        run_upd_cmd "${BIN_DIR}/grype" db update || step_rc=$?
      fi
      if [ "$step_rc" -eq 0 ]; then
        log_line "[完成] Grype 資料庫已更新"
        ok_items+=("Grype 資料庫")
      else
        log_line "[失敗] Grype 資料庫更新失敗（exit ${step_rc}）"
        fail_items+=("Grype 資料庫（exit ${step_rc}）")
      fi
    else
      log_line "[失敗] Grype 資料庫更新失敗（找不到 grype 執行檔）"
      fail_items+=("Grype 資料庫（找不到執行檔）")
    fi
  fi

  if [ "$want_osv" = true ]; then
    emit 84 "正在檢查／安裝 OSV-Scanner..."
    step_rc=0
    run_upd_cmd install_or_update_binary osv-scanner google/osv-scanner || step_rc=$?
    if [ "$step_rc" -eq 0 ]; then
      ok_items+=("OSV-Scanner 執行檔")
      log_line "[提醒] OSV-Scanner：線上掃描時查詢 api.osv.dev；離線掃描需先下載離線資料庫"
      log_line "       （./scanpack.sh auto update osv-db，約 1.4 GB）。"
    else
      log_line "[失敗] OSV-Scanner 執行檔安裝／更新失敗（exit ${step_rc}）"
      fail_items+=("OSV-Scanner 執行檔（exit ${step_rc}）")
    fi
  fi

  if [ "$want_osv_db" = true ]; then
    emit 90 "正在更新 OSV 離線資料庫（約 1.4G）..."
    step_rc=0
    if [ "${#osv_ecos[@]}" -gt 0 ]; then
      run_upd_cmd python3 "${PACK_DIR}/osv_db.py" download "${osv_ecos[@]}" || step_rc=$?
    else
      run_upd_cmd python3 "${PACK_DIR}/osv_db.py" download || step_rc=$?
    fi
    if [ "$step_rc" -eq 0 ]; then
      ok_items+=("OSV 離線資料庫")
    else
      log_line "[失敗] OSV 離線資料庫更新失敗（exit ${step_rc}）"
      fail_items+=("OSV 離線資料庫（exit ${step_rc}）")
    fi
  fi

  if [ "$want_trivy" = true ] || [ "$want_grype" = true ] || [ "$want_osv" = true ]; then
    emit 95 "正在更新 Canonical Ubuntu 官方漏洞狀態索引..."
    local ubuntu_db_path="${UCSS_UBUNTU_DB:-${CACHE_DIR}/ubuntu/status.sqlite}"
    step_rc=0
    run_upd_cmd python3 "${PACK_DIR}/ubuntu_status.py" update --db "$ubuntu_db_path" || step_rc=$?
    if [ "$step_rc" -eq 0 ]; then
      log_line "[完成] Canonical Ubuntu 官方漏洞狀態索引已更新"
      ok_items+=("Canonical Ubuntu 官方索引")
    else
      log_line "[失敗] Canonical Ubuntu 官方漏洞狀態索引更新失敗（exit ${step_rc}）"
      log_line "[警告] Canonical Ubuntu 官方漏洞狀態索引更新失敗，保留既有索引（若有）"
      fail_items+=("Canonical Ubuntu 官方索引（exit ${step_rc}）")
    fi
  fi

  local ok_summary="無" fail_summary="無" item
  if [ "${#ok_items[@]}" -gt 0 ]; then
    ok_summary=""
    for item in "${ok_items[@]}"; do
      ok_summary="${ok_summary:+${ok_summary}、}${item}"
    done
  fi
  if [ "${#fail_items[@]}" -gt 0 ]; then
    fail_summary=""
    for item in "${fail_items[@]}"; do
      fail_summary="${fail_summary:+${fail_summary}、}${item}"
    done
  fi
  log_line ""
  log_line "=== 更新彙整 ==="
  log_line "成功項目（${#ok_items[@]}）：${ok_summary}"
  log_line "失敗項目（${#fail_items[@]}）：${fail_summary}"

  if [ "${#fail_items[@]}" -gt 0 ]; then
    emit 100 "安裝／更新結束（${#fail_items[@]} 項失敗）。"
    return 1
  fi
  emit 100 "安裝／更新完成。"
  return 0
}

self_update_check() {
  refuse_if_offline "ucss-pack 自我更新" 2>&1 || return 5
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
  chmod +x "${PACK_DIR}/scanpack.sh" "${PACK_DIR}/collector.py" "${PACK_DIR}/report_gen.py" "${PACK_DIR}/web_console.py" 2>/dev/null || true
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
      "請勾選要安裝或更新的工具組（已是最新版會跳過不下載）：" 18 86 4 \
      "trivy"  "Trivy（${tv}）：OS／容器／lockfile 快掃（DB 約 1.9G）" ON \
      "grype"  "Syft ${sv}+Grype ${gv}：SBOM、EPSS/Risk（DB 約 4.1G）" ON \
      "osv"    "OSV-Scanner（${ov}）：Python/Node 相依（約 253M）" ON \
      "osv-db" "OSV 離線資料庫（約 1.4G，離線掃描用）" OFF \
      3>&1 1>&2 2>&3 || true)"
    [ -n "$selected" ] || return 0
    local logf upd_rc=0 rc_file=""
    logf="$(mktemp)" || return 1
    rc_file="$(mktemp)" || { rm -f "$logf"; return 1; }
    _TEMP_PATHS+=("$logf" "$rc_file")
    (
      _TEMP_PATHS=()
      restore_default_traps
      local inner_rc=0
      run_update_selected "$selected" "$logf" || inner_rc=$?
      printf '%s\n' "$inner_rc" > "$rc_file" 2>/dev/null || true
      exit "$inner_rc"
    ) | "$TUI" --title "正在安裝／更新（請稍候）" --gauge "準備中..." 9 74 0 || upd_rc=$?
    if [ -s "$rc_file" ]; then
      local recorded_rc=""
      recorded_rc="$(tr -d '[:space:]' < "$rc_file" 2>/dev/null || true)"
      [ -n "$recorded_rc" ] && upd_rc="$recorded_rc"
    fi
    rm -f "$rc_file"
    local res_title="安裝／更新結果"
    [ "${upd_rc:-0}" -eq 0 ] || res_title="安裝／更新結果（有項目失敗）"
    tui_msg "$res_title" "$(tail -n 25 "$logf")" 20 78
    rm -f "$logf"
  else
    echo "=== 工具適用場景 ==="
    echo "  trivy  : Trivy（${tv}）— OS／容器／lockfile 快掃主力（DB 約 1.9G）"
    echo "  grype  : Syft ${sv}+Grype ${gv} — 標準 SBOM、EPSS/Risk 與 OpenVEX（DB 約 4.1G）"
    echo "  osv    : OSV-Scanner（${ov}）— Python/Node 相依強項（約 253M）"
    echo "  osv-db : OSV 離線資料庫（約 1.4G，供離線模式掃描使用）"
    read -r -p "請輸入要安裝的工具（空白分隔，例如 trivy grype osv osv-db）: " selected || return 0
    [ -n "$selected" ] || return 0
    local tok upd_check_ok=true
    for tok in ${selected//,/ }; do
      case "$tok" in
        trivy|grype|osv|osv-db) ;;
        *) upd_check_ok=false; break ;;
      esac
    done
    if [ "$upd_check_ok" != true ]; then
      echo "ERROR: 無效的掃描引擎 '${selected}'（僅支援 trivy、grype、osv、osv-db）。" >&2
      return 2
    fi
    local upd_rc=0
    run_update_selected "$selected" || upd_rc=$?
    if [ "$upd_rc" -ne 0 ]; then
      echo "[失敗] 安裝／更新未全部成功（exit ${upd_rc}），請檢查上方失敗項目。" >&2
    fi
  fi
  return 0
}

menu_update() {
  local usel=""
  if is_offline; then
    tui_msg "離線模式" "目前是離線模式（UCSS_OFFLINE），不執行需要連網的安裝、更新與自我更新。"
    return 0
  fi
  if [ -n "$TUI" ]; then
    usel="$("$TUI" --title "安裝／更新掃描工具與 ucss-pack" --menu "請選擇操作項目：" 14 76 2 \
      "1" "安裝／更新掃描工具（Trivy / Syft+Grype / OSV-Scanner）" \
      "2" "檢查並更新 ucss-pack 本身（git pull）" \
      3>&1 1>&2 2>&3 || true)"
  else
    echo "1) 安裝／更新掃描工具  2) 檢查並更新 ucss-pack 本身"
    read -r -p "選擇 [1-2]: " usel || return 0
  fi
  case "$usel" in
    1) menu_update_tools ;;
    2) self_update_run true ;;
    *) return 0 ;;
  esac
}

collect_local_runtime() {
  local out_json="$1"
  python3 - "$out_json" "$PACK_DIR" <<'PY'
import hashlib, json, os, shutil, subprocess, sys, time
out, pack_dir = sys.argv[1], sys.argv[2]
if pack_dir not in sys.path:
    sys.path.insert(0, pack_dir)
import pro_probe
import ubuntu_status
def run(cmd):
    try:
        return subprocess.check_output(cmd, shell=True, stderr=subprocess.DEVNULL, text=True).strip()
    except Exception:
        return ""
os_pretty = ""
os_id = ""
os_version_id = ""
if os.path.exists("/etc/os-release"):
    for ln in open("/etc/os-release", errors="replace"):
        if ln.startswith("PRETTY_NAME="):
            os_pretty = ln.split("=", 1)[1].strip().strip('"').strip("'")
        elif ln.startswith("ID="):
            os_id = ln.split("=", 1)[1].strip().strip('"').strip("'")
        elif ln.startswith("VERSION_ID="):
            os_version_id = ln.split("=", 1)[1].strip().strip('"').strip("'")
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
eol = False
eol_note = ""
if os_id.lower() == "ubuntu":
    sup = ubuntu_status.compute_ubuntu_support(os_version_id)
    eol = bool(sup.get("eol"))
    eol_note = str(sup.get("eol_note") or "")
data = {
    "target_uid": target_uid,
    "os_pretty": os_pretty or "Linux",
    "os_id": os_id,
    "os_version_id": os_version_id,
    "kernel_running": run("uname -r") or "N/A",
    "reboot_required": reboot,
    "reboot_pkgs": reboot_pkgs,
    "livepatch": lp,
    "eol": eol,
    "eol_note": eol_note,
    "modules": mods,
}
try:
    data["pro_status"] = pro_probe.sanitize(pro_probe.probe("/"))
    data["pro_status"]["collected_at"] = time.strftime("%Y-%m-%d")
except Exception:
    data["pro_status"] = {}
json.dump(data, open(out, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
PY
}

collect_dir_runtime() {
  local src_dir="$1" out_json="$2"
  python3 - "$src_dir" "$out_json" "$PACK_DIR" <<'PY'
import hashlib, json, os, sys
src, out, pack_dir = sys.argv[1], sys.argv[2], sys.argv[3]
if pack_dir not in sys.path:
    sys.path.insert(0, pack_dir)
import pro_probe
import ubuntu_status
os_pretty = "Unknown"
os_id = ""
os_version_id = ""
osrel = os.path.join(src, "etc/os-release")
if os.path.exists(osrel):
    for ln in open(osrel, errors="replace"):
        if ln.startswith("PRETTY_NAME="):
            os_pretty = ln.split("=", 1)[1].strip().strip('"').strip("'")
        elif ln.startswith("ID="):
            os_id = ln.split("=", 1)[1].strip().strip('"').strip("'")
        elif ln.startswith("VERSION_ID="):
            os_version_id = ln.split("=", 1)[1].strip().strip('"').strip("'")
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
eol = False
eol_note = ""
if os_id.lower() == "ubuntu":
    sup = ubuntu_status.compute_ubuntu_support(os_version_id)
    eol = bool(sup.get("eol"))
    eol_note = str(sup.get("eol_note") or "")
data = {
    "target_uid": target_uid,
    "os_pretty": os_pretty,
    "os_id": os_id,
    "os_version_id": os_version_id,
    "kernel_running": kver,
    "reboot_required": reboot,
    "reboot_pkgs": [],
    "livepatch": lp,
    "eol": eol,
    "eol_note": eol_note,
    "modules": mods,
    "host_owner": str(host_info.get("owner") or "").strip(),
    "host_addr": str(host_info.get("host") or "").strip(),
    "host_port": host_port,
    "host_user": str(host_info.get("user") or "").strip(),
    "host_notes": str(host_info.get("notes") or "").strip(),
}
pro_file = os.path.join(src, "meta/pro_status.json")
if os.path.exists(pro_file):  # no file = collected before this field existed
    try:
        with open(pro_file, encoding="utf-8", errors="replace") as f:
            data["pro_status"] = pro_probe.sanitize(json.loads(f.read(65536)))
    except Exception:
        data["pro_status"] = {}
json.dump(data, open(out, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
PY
}

SCAN_USE_GAUGE=false
SCAN_WARN_LOG=""
LAST_ENGINE_STATUS=""

_log_scan_warn() {
  local msg="$1"
  if [ -n "${SCAN_WARN_LOG:-}" ]; then
    printf '%s\n' "$msg" >> "$SCAN_WARN_LOG"
  fi
  if [ "${SCAN_USE_GAUGE:-false}" != true ]; then
    printf '%s\n' "$msg" >&2
  fi
}

record_engine_status() {
  local raw_dir="$1" target_name="$2" engine="$3" status="$4" exit_code="${5:-}" reason="${6:-}"
  python3 - "$raw_dir" "$target_name" "$engine" "$status" "$exit_code" "$reason" <<'PY'
import json, os, sys, tempfile
raw_dir, target_name, engine, status, exit_code_raw, reason = sys.argv[1:7]
os.makedirs(raw_dir, exist_ok=True)
out_path = os.path.join(raw_dir, f"{target_name}-engines.json")
data = {}
if os.path.exists(out_path):
    try:
        with open(out_path, "r", encoding="utf-8", errors="replace") as f:
            loaded = json.load(f)
            if isinstance(loaded, dict):
                data = loaded
    except Exception:
        data = {}
ec = None
if exit_code_raw not in ("", "null", "None"):
    try:
        ec = int(exit_code_raw)
    except ValueError:
        ec = exit_code_raw
data[engine] = {
    "status": status,
    "exit_code": ec,
    "reason": reason,
}
fd, tmp_path = tempfile.mkstemp(prefix=".eng-", suffix=".tmp", dir=raw_dir)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(tmp_path, out_path)
except Exception:
    try:
        os.unlink(tmp_path)
    except OSError:
        pass
    raise
PY
}

run_engine_cmd() {
  local target_name="$1" eng="$2" raw_dir="$3"
  shift 3
  local err_log="${raw_dir}/${target_name}-${eng}.err.log"
  local rc=0
  if [ "$eng" = "osv" ] && is_offline; then
    # 缺資料庫的訊息可能出現在任一輸出，一起收
    "$@" >"$err_log" 2>&1 || rc=$?
  else
    "$@" >/dev/null 2>"$err_log" || rc=$?
  fi
  local status="ok" reason=""
  if [ "$eng" = "osv" ] && is_offline \
    && grep -qiE 'no offline version of the OSV database|unable to fetch OSV database' "$err_log"; then
    # 即使結束碼是 0 或 1，結果也不完整
    status="failed"
    reason="offline_db_error"
  elif [ "$eng" = "osv" ]; then
    # osv-scanner exit codes per official docs: 0=no vulns, 1=vulns found, 127=general error, 128=no packages found
    if [ "$rc" -eq 0 ]; then
      status="ok"
      reason=""
      rm -f "$err_log"
    elif [ "$rc" -eq 1 ]; then
      status="ok"
      reason="vulnerabilities_found"
      rm -f "$err_log"
    elif [ "$rc" -eq 127 ]; then
      status="failed"
      reason="general_error"
    elif [ "$rc" -eq 128 ]; then
      status="failed"
      reason="no_packages_found"
    else
      status="failed"
      reason="exit_${rc}"
      [ "$rc" -ne 137 ] || reason="killed_137"
    fi
  else
    if [ "$rc" -eq 0 ]; then
      status="ok"
      reason=""
      if [ ! -s "$err_log" ]; then
        rm -f "$err_log"
      fi
    else
      status="failed"
      reason="exit_${rc}"
      [ "$rc" -ne 137 ] || reason="killed_137"
    fi
  fi
  LAST_ENGINE_STATUS="$status"
  record_engine_status "$raw_dir" "$target_name" "$eng" "$status" "$rc" "$reason"
  if [ "$status" = "failed" ]; then
    local hint=""
    [ "$rc" -ne 137 ] || hint="：被系統強制結束，最可能是記憶體不足；可用 sudo dmesg 確認"
    _log_scan_warn "[WARN] ${target_name}/${eng} 執行失敗（exit ${rc}${reason:+，${reason}}，詳見 raw/${target_name}-${eng}.err.log）${hint}"
  fi
  return 0
}

set_trivy_flags() {
  TRIVY_FLAGS=(--offline-scan --skip-db-update --skip-version-check --disable-telemetry)
  if is_offline; then TRIVY_FLAGS+=(--skip-java-db-update); fi
}

# 離線時先確認資料庫齊全；不齊就記 skipped，不執行 OSV
run_osv_engine() {
  local name="$1" raw_dir="$2" missing="" reason=""
  shift 2
  if is_offline; then
    if ! missing="$(python3 "${PACK_DIR}/osv_db.py" missing "${raw_dir}/${name}.cdx.json")"; then
      reason="offline_db_unknown"
    elif [ -n "$missing" ]; then
      reason="offline_db_missing:${missing}"
    fi
    if [ -n "$reason" ]; then
      record_engine_status "$raw_dir" "$name" "osv" "skipped" "" "$reason"
      _log_scan_warn "[WARN] ${name}/osv 已略過：缺少 OSV 離線資料庫（${missing:-無法判斷需要哪些}）"
      return 0
    fi
    set -- "$@" --offline
    # OSV-Scanner 會把命中的整筆通報載入記憶體；先建只含這台主機套件的資料庫
    local slim_log="${raw_dir}/${name}-osv-slim.err.log"
    local slim_rc=1
    if OSV_SLIM_DIR="$(mktemp -d "${CACHE_DIR}/osv-slim.XXXXXX" 2>"$slim_log")"; then
      _TEMP_PATHS+=("$OSV_SLIM_DIR")
      slim_rc=0
      python3 "${PACK_DIR}/osv_db.py" slim "${raw_dir}/${name}.cdx.json" "$OSV_SLIM_DIR" >"$slim_log" 2>&1 || slim_rc=$?
    fi
    if [ "$slim_rc" -eq 0 ]; then
      rm -f "$slim_log"
      set -- env "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=${OSV_SLIM_DIR}" "$@"
    elif [ "$slim_rc" -eq 3 ]; then
      # OSV-Scanner 會默默跳過讀不到的紀錄，照跑會漏報卻顯示正常
      osv_slim_cleanup
      record_engine_status "$raw_dir" "$name" "osv" "failed" "" "offline_db_error"
      _log_scan_warn "[WARN] ${name}/osv 未執行：OSV 離線資料庫損壞，請連網後重新執行 ./scanpack.sh auto update osv-db（詳見 raw/${name}-osv-slim.err.log）"
      return 0
    else
      osv_slim_cleanup
      _log_scan_warn "[WARN] ${name}/osv 無法精簡離線資料庫，改用完整資料庫（較耗記憶體，詳見 raw/${name}-osv-slim.err.log）"
    fi
  fi
  run_engine_cmd "$name" osv "$raw_dir" "$@"
  osv_slim_cleanup
}

scan_rootfs_target() {
  local name="$1" src_dir="$2" raw_dir="$3" engines="$4"
  set_trivy_flags
  collect_dir_runtime "$src_dir" "${raw_dir}/${name}-runtime.json" || _log_scan_warn "[WARN] ${name} 無法產生 runtime metadata"
  if [ -f "${src_dir}/meta/host_info.json" ]; then
    cp -f "${src_dir}/meta/host_info.json" "${raw_dir}/${name}-host_info.json" || true
  elif [ -f "${src_dir}/host_info.json" ]; then
    cp -f "${src_dir}/host_info.json" "${raw_dir}/${name}-host_info.json" || true
  fi

  if ! engine_selected "$engines" "trivy"; then
    record_engine_status "$raw_dir" "$name" "trivy" "not_selected" "" "not_selected"
  elif [ ! -x "${BIN_DIR}/trivy" ]; then
    record_engine_status "$raw_dir" "$name" "trivy" "skipped" "" "binary_missing"
    _log_scan_warn "[WARN] ${name}/trivy 執行檔不存在，已略過"
  else
    run_engine_cmd "$name" trivy "$raw_dir" \
      "${BIN_DIR}/trivy" fs "$src_dir" --scanners vuln "${TRIVY_FLAGS[@]}" --format json --output "${raw_dir}/${name}-trivy.json" -q
  fi

  local syft_ok=false
  if ! engine_selected "$engines" "grype" && ! engine_selected "$engines" "osv"; then
    record_engine_status "$raw_dir" "$name" "syft" "not_selected" "" "not_selected"
  elif [ ! -x "${BIN_DIR}/syft" ]; then
    record_engine_status "$raw_dir" "$name" "syft" "skipped" "" "binary_missing"
    _log_scan_warn "[WARN] ${name}/syft 執行檔不存在，已略過"
  else
    run_engine_cmd "$name" syft "$raw_dir" \
      "${BIN_DIR}/syft" scan "dir:${src_dir}" -o "cyclonedx-json=${raw_dir}/${name}.cdx.json" -q
    if [ "$LAST_ENGINE_STATUS" = "ok" ] && [ -s "${raw_dir}/${name}.cdx.json" ]; then
      syft_ok=true
    fi
  fi

  if ! engine_selected "$engines" "grype"; then
    record_engine_status "$raw_dir" "$name" "grype" "not_selected" "" "not_selected"
  elif [ ! -x "${BIN_DIR}/grype" ]; then
    record_engine_status "$raw_dir" "$name" "grype" "skipped" "" "binary_missing"
    _log_scan_warn "[WARN] ${name}/grype 執行檔不存在，已略過"
  elif [ "$syft_ok" != true ]; then
    record_engine_status "$raw_dir" "$name" "grype" "skipped" "" "syft_failed"
    _log_scan_warn "[WARN] ${name}/grype 因 Syft 未產生有效 SBOM，已略過"
  else
    run_engine_cmd "$name" grype "$raw_dir" \
      "${BIN_DIR}/grype" "sbom:${raw_dir}/${name}.cdx.json" -o json --file "${raw_dir}/${name}-grype.json" -q
  fi

  if ! engine_selected "$engines" "osv"; then
    record_engine_status "$raw_dir" "$name" "osv" "not_selected" "" "not_selected"
  elif [ ! -x "${BIN_DIR}/osv-scanner" ]; then
    record_engine_status "$raw_dir" "$name" "osv" "skipped" "" "binary_missing"
    _log_scan_warn "[WARN] ${name}/osv 執行檔不存在，已略過"
  elif [ "$syft_ok" != true ]; then
    record_engine_status "$raw_dir" "$name" "osv" "skipped" "" "syft_failed"
    _log_scan_warn "[WARN] ${name}/osv 因 Syft 未產生有效 SBOM，已略過"
  else
    run_osv_engine "$name" "$raw_dir" \
      "${BIN_DIR}/osv-scanner" scan source --verbosity error "${raw_dir}/${name}.cdx.json" --format json --output-file "${raw_dir}/${name}-osv.json"
  fi
}

scan_local_target() {
  local name="$1" raw_dir="$2" engines="$3"
  set_trivy_flags
  collect_local_runtime "${raw_dir}/${name}-runtime.json" || _log_scan_warn "[WARN] ${name} 無法產生 runtime metadata"

  if ! engine_selected "$engines" "trivy"; then
    record_engine_status "$raw_dir" "$name" "trivy" "not_selected" "" "not_selected"
  elif [ ! -x "${BIN_DIR}/trivy" ]; then
    record_engine_status "$raw_dir" "$name" "trivy" "skipped" "" "binary_missing"
    _log_scan_warn "[WARN] ${name}/trivy 執行檔不存在，已略過"
  else
    run_engine_cmd "$name" trivy "$raw_dir" \
      "${BIN_DIR}/trivy" fs / --scanners vuln --skip-dirs /proc,/sys,/dev,/run,/tmp "${TRIVY_FLAGS[@]}" --format json --output "${raw_dir}/${name}-trivy.json" -q
  fi

  local syft_src=""
  if [ -e /var/lib/dpkg/status ] || [ -d /var/lib/dpkg ]; then
    syft_src="dir:/var/lib/dpkg"
  elif [ -d /var/lib/rpm ]; then
    syft_src="dir:/var/lib/rpm"
  elif [ -e /lib/apk/db/installed ]; then
    syft_src="dir:/lib/apk/db"
  fi

  local syft_ok=false
  if ! engine_selected "$engines" "grype" && ! engine_selected "$engines" "osv"; then
    record_engine_status "$raw_dir" "$name" "syft" "not_selected" "" "not_selected"
  elif [ ! -x "${BIN_DIR}/syft" ]; then
    record_engine_status "$raw_dir" "$name" "syft" "skipped" "" "binary_missing"
    _log_scan_warn "[WARN] ${name}/syft 執行檔不存在，已略過"
  elif [ -z "$syft_src" ]; then
    record_engine_status "$raw_dir" "$name" "syft" "skipped" "" "no_package_db"
    _log_scan_warn "[WARN] ${name}/syft 未偵測到 /var/lib/dpkg、/var/lib/rpm 或 /lib/apk/db/installed，已略過 SBOM 產生"
  else
    run_engine_cmd "$name" syft "$raw_dir" \
      "${BIN_DIR}/syft" scan "$syft_src" -o "cyclonedx-json=${raw_dir}/${name}.cdx.json" -q
    if [ "$LAST_ENGINE_STATUS" = "ok" ] && [ -s "${raw_dir}/${name}.cdx.json" ]; then
      syft_ok=true
    fi
  fi

  if ! engine_selected "$engines" "grype"; then
    record_engine_status "$raw_dir" "$name" "grype" "not_selected" "" "not_selected"
  elif [ ! -x "${BIN_DIR}/grype" ]; then
    record_engine_status "$raw_dir" "$name" "grype" "skipped" "" "binary_missing"
    _log_scan_warn "[WARN] ${name}/grype 執行檔不存在，已略過"
  elif [ "$syft_ok" != true ]; then
    record_engine_status "$raw_dir" "$name" "grype" "skipped" "" "syft_failed"
    _log_scan_warn "[WARN] ${name}/grype 因 Syft 未產生有效 SBOM，已略過"
  else
    run_engine_cmd "$name" grype "$raw_dir" \
      "${BIN_DIR}/grype" "sbom:${raw_dir}/${name}.cdx.json" -o json --file "${raw_dir}/${name}-grype.json" -q
  fi

  if ! engine_selected "$engines" "osv"; then
    record_engine_status "$raw_dir" "$name" "osv" "not_selected" "" "not_selected"
  elif [ ! -x "${BIN_DIR}/osv-scanner" ]; then
    record_engine_status "$raw_dir" "$name" "osv" "skipped" "" "binary_missing"
    _log_scan_warn "[WARN] ${name}/osv 執行檔不存在，已略過"
  elif [ "$syft_ok" != true ]; then
    record_engine_status "$raw_dir" "$name" "osv" "skipped" "" "syft_failed"
    _log_scan_warn "[WARN] ${name}/osv 因 Syft 未產生有效 SBOM，已略過"
  else
    run_osv_engine "$name" "$raw_dir" \
      "${BIN_DIR}/osv-scanner" scan source --verbosity error "${raw_dir}/${name}.cdx.json" --format json --output-file "${raw_dir}/${name}-osv.json"
  fi
}

scan_archive_target() {
  local name="$1" tar_path="$2" raw_dir="$3" engines="$4"
  set_trivy_flags
  local img_id=""
  img_id="$(tar -xOf "$tar_path" manifest.json 2>/dev/null | python3 -c "import sys,json; d=json.load(sys.stdin); cfg=str(d[0].get('Config','') or ''); print((cfg[:-5] if cfg.endswith('.json') else cfg)[:16])" 2>/dev/null || true)"
  python3 - "$name" "$img_id" "${raw_dir}/${name}-runtime.json" <<'PY' || _log_scan_warn "[WARN] ${name} 無法產生 runtime metadata"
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

  if ! engine_selected "$engines" "trivy"; then
    record_engine_status "$raw_dir" "$name" "trivy" "not_selected" "" "not_selected"
  elif [ ! -x "${BIN_DIR}/trivy" ]; then
    record_engine_status "$raw_dir" "$name" "trivy" "skipped" "" "binary_missing"
    _log_scan_warn "[WARN] ${name}/trivy 執行檔不存在，已略過"
  else
    run_engine_cmd "$name" trivy "$raw_dir" \
      "${BIN_DIR}/trivy" image --input "$tar_path" "${TRIVY_FLAGS[@]}" --format json --output "${raw_dir}/${name}-trivy.json" -q
  fi

  local syft_ok=false
  if ! engine_selected "$engines" "grype" && ! engine_selected "$engines" "osv"; then
    record_engine_status "$raw_dir" "$name" "syft" "not_selected" "" "not_selected"
  elif [ ! -x "${BIN_DIR}/syft" ]; then
    record_engine_status "$raw_dir" "$name" "syft" "skipped" "" "binary_missing"
    _log_scan_warn "[WARN] ${name}/syft 執行檔不存在，已略過"
  else
    run_engine_cmd "$name" syft "$raw_dir" \
      "${BIN_DIR}/syft" scan "docker-archive:${tar_path}" -o "cyclonedx-json=${raw_dir}/${name}.cdx.json" -q
    if [ "$LAST_ENGINE_STATUS" = "ok" ] && [ -s "${raw_dir}/${name}.cdx.json" ]; then
      syft_ok=true
    fi
  fi

  if ! engine_selected "$engines" "grype"; then
    record_engine_status "$raw_dir" "$name" "grype" "not_selected" "" "not_selected"
  elif [ ! -x "${BIN_DIR}/grype" ]; then
    record_engine_status "$raw_dir" "$name" "grype" "skipped" "" "binary_missing"
    _log_scan_warn "[WARN] ${name}/grype 執行檔不存在，已略過"
  elif [ "$syft_ok" != true ]; then
    record_engine_status "$raw_dir" "$name" "grype" "skipped" "" "syft_failed"
    _log_scan_warn "[WARN] ${name}/grype 因 Syft 未產生有效 SBOM，已略過"
  else
    run_engine_cmd "$name" grype "$raw_dir" \
      "${BIN_DIR}/grype" "sbom:${raw_dir}/${name}.cdx.json" -o json --file "${raw_dir}/${name}-grype.json" -q
  fi

  if ! engine_selected "$engines" "osv"; then
    record_engine_status "$raw_dir" "$name" "osv" "not_selected" "" "not_selected"
  elif [ ! -x "${BIN_DIR}/osv-scanner" ]; then
    record_engine_status "$raw_dir" "$name" "osv" "skipped" "" "binary_missing"
    _log_scan_warn "[WARN] ${name}/osv 執行檔不存在，已略過"
  elif is_offline && [ "$syft_ok" != true ]; then
    record_engine_status "$raw_dir" "$name" "osv" "skipped" "" "offline_db_unknown"
    _log_scan_warn "[WARN] ${name}/osv 已略過：沒有可用的 SBOM，無法判斷需要哪些 OSV 離線資料庫"
  else
    run_osv_engine "$name" "$raw_dir" \
      "${BIN_DIR}/osv-scanner" scan image --archive "$tar_path" --verbosity error --format json --output-file "${raw_dir}/${name}-osv.json"
  fi
}

run_scan_job() {
  local mode="$1" path_arg="$2" engines="$3" use_gauge="${4:-false}" summary_out="${5:-}"
  case "$mode" in
    local|collected|tar|image) ;;
    *)
      local mode_err="不支援的掃描模式 '${mode}'（僅支援 local、collected、image、tar）。"
      [ -n "$summary_out" ] && printf '%s\n' "$mode_err" > "$summary_out"
      printf 'ERROR: %s\n' "$mode_err" >&2
      return 2
      ;;
  esac
  if [ "$mode" != "local" ]; then
    if [ -z "$path_arg" ] || [ ! -e "$path_arg" ]; then
      local path_err="找不到掃描路徑：${path_arg:-<空>}"
      [ -n "$summary_out" ] && printf '%s\n' "$path_err" > "$summary_out"
      printf 'ERROR: %s\n' "$path_err" >&2
      return 1
    fi
  fi
  # Validate selected engine names strictly before touching filesystem
  local norm_engines=""
  if ! norm_engines="$(normalize_engines_csv "$engines")"; then
    local eng_err="無效的掃描引擎 '${engines}'（僅支援 trivy、grype、osv）。"
    [ -n "$summary_out" ] && printf '%s\n' "$eng_err" > "$summary_out"
    printf 'ERROR: %s\n' "$eng_err" >&2
    return 2
  fi
  engines="$norm_engines"
  # Keep the selected list as-is: a selected engine with a missing binary is recorded as skipped.
  if [ -z "$(filter_installed_engines "$engines")" ]; then
    local err_msg="找不到任何已安裝的掃描工具（BIN_DIR=${BIN_DIR}），請先安裝工具後再掃描。"
    [ -n "$summary_out" ] && echo "$err_msg" > "$summary_out"
    echo "ERROR: ${err_msg}" >&2
    return 1
  fi

  if [ "$BASH_SUBSHELL" -ne 0 ]; then
    _TEMP_PATHS=()
    restore_default_traps
  fi

  local ts report_dir raw_dir scan_pid_file
  ts="$(date +%Y%m%d-%H%M%S)"
  report_dir="${REPORT_ROOT}/${ts}"
  raw_dir="${report_dir}/raw"
  if ! mkdir -p "$raw_dir"; then
    local mkdir_err="無法建立報告目錄：${raw_dir}"
    [ -n "$summary_out" ] && printf '%s\n' "$mkdir_err" > "$summary_out"
    printf 'ERROR: %s\n' "$mkdir_err" >&2
    return 1
  fi
  scan_pid_file="${report_dir}/.scanning.pid"
  sh -c 'echo $PPID; true' > "$scan_pid_file" 2>/dev/null || true
  _TEMP_PATHS+=("$scan_pid_file")

  SCAN_USE_GAUGE="$use_gauge"
  SCAN_WARN_LOG=""
  if [ "$use_gauge" = true ]; then
    SCAN_WARN_LOG="$(mktemp)" || SCAN_WARN_LOG=""
    [ -n "$SCAN_WARN_LOG" ] && _TEMP_PATHS+=("$SCAN_WARN_LOG")
  fi

  emit_g() {
    local pct="$1" msg="$2"
    if [ "$use_gauge" = true ]; then
      printf "XXX\n%d\n%s\nXXX\n" "$pct" "$msg"
    else
      echo "$msg"
    fi
  }

  local tgt_rc=0
  python3 - "$mode" "$path_arg" "$report_dir" <<'PY' || tgt_rc=$?
import json, os, sys
mode, arg, rdir = sys.argv[1], sys.argv[2], sys.argv[3]
targets = []
if mode == "local":
    targets.append({"name": os.uname().nodename, "kind": "local-host", "src": "/"})
elif mode == "collected":
    if os.path.isdir(arg):
        for entry in sorted(os.listdir(arg)):
            p = os.path.join(arg, entry)
            if os.path.isdir(p):
                targets.append({"name": entry, "kind": "host-collected", "src": p})
elif mode in ("tar", "image"):
    if os.path.isdir(arg):
        for entry in sorted(os.listdir(arg)):
            if entry.endswith(".tar"):
                targets.append({"name": entry[:-4], "kind": "container-tar", "src": os.path.join(arg, entry)})
    elif os.path.isfile(arg):
        bname = os.path.basename(arg)
        targets.append({"name": bname[:-4] if bname.endswith(".tar") else bname, "kind": "container-tar", "src": arg})
with open(os.path.join(rdir, "targets.json"), "w", encoding="utf-8") as f:
    json.dump(targets, f, ensure_ascii=False, indent=2)
PY

  local targets_json="${report_dir}/targets.json"
  local count="" cnt_rc=0
  if [ "$tgt_rc" -eq 0 ] && [ -f "$targets_json" ]; then
    count="$(python3 - "$targets_json" <<'PY' || cnt_rc=$?
import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    print(len(json.load(f)))
PY
)"
  else
    cnt_rc="${tgt_rc:-1}"
  fi
  if [ "$cnt_rc" -ne 0 ] || ! [[ "$count" =~ ^[0-9]+$ ]]; then
    local tgt_err="建立掃描目標清單失敗（targets.json 無法解析）。"
    [ -n "$summary_out" ] && printf '%s\n' "$tgt_err" > "$summary_out"
    printf 'ERROR: %s\n' "$tgt_err" >&2
    [ -n "$SCAN_WARN_LOG" ] && rm -f "$SCAN_WARN_LOG"
    SCAN_WARN_LOG=""
    SCAN_USE_GAUGE=false
    rm -rf "$report_dir"
    return 1
  fi
  if [ "$count" -eq 0 ]; then
    local empty_msg="找不到可掃描的目標（mode=${mode}, path=${path_arg}，targets.json 為空）。"
    [ -n "$summary_out" ] && printf '%s\n' "$empty_msg" > "$summary_out"
    printf 'ERROR: %s\n' "$empty_msg" >&2
    [ -n "$SCAN_WARN_LOG" ] && rm -f "$SCAN_WARN_LOG"
    SCAN_WARN_LOG=""
    SCAN_USE_GAUGE=false
    rm -rf "$report_dir"
    return 1
  fi

  if is_offline; then
    offline_env_apply
    if ! offline_guard_start "$raw_dir"; then
      local guard_err="離線攔截程式無法啟動，已停止掃描（未執行任何掃描工具）。"
      [ -n "$summary_out" ] && printf '%s\n' "$guard_err" > "$summary_out"
      printf 'ERROR: %s\n' "$guard_err" >&2
      [ -n "$SCAN_WARN_LOG" ] && rm -f "$SCAN_WARN_LOG"
      SCAN_WARN_LOG=""
      SCAN_USE_GAUGE=false
      rm -rf "$report_dir"
      return 1
    fi
  fi

  local idx=0
  while [ "$idx" -lt "$count" ]; do
    local tname="" tkind="" tsrc="" pct meta_rc=0 t_meta=""
    t_meta="$(python3 - "$targets_json" "$idx" <<'PY' || meta_rc=$?
import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    item = json.load(f)[int(sys.argv[2])]
print(item["name"])
print(item["kind"])
print(item["src"])
PY
)"
    if [ "$meta_rc" -ne 0 ] || [ -z "$t_meta" ]; then
      if is_offline; then offline_guard_stop; fi
      local meta_err="無法讀取第 $((idx + 1)) 個掃描目標資訊。"
      [ -n "$summary_out" ] && printf '%s\n' "$meta_err" > "$summary_out"
      printf 'ERROR: %s\n' "$meta_err" >&2
      rm -f "$scan_pid_file" 2>/dev/null || true
      [ -n "$SCAN_WARN_LOG" ] && rm -f "$SCAN_WARN_LOG"
      SCAN_WARN_LOG=""
      SCAN_USE_GAUGE=false
      return 1
    fi
    tname="$(printf '%s\n' "$t_meta" | sed -n '1p')"
    tkind="$(printf '%s\n' "$t_meta" | sed -n '2p')"
    tsrc="$(printf '%s\n' "$t_meta" | sed -n '3p')"
    pct=$(( (idx * 85) / count + 5 ))
    emit_g "$pct" "正在掃描（$((idx + 1))/${count}）：${tname}"
    if [ "$tkind" = "container-tar" ]; then
      scan_archive_target "$tname" "$tsrc" "$raw_dir" "$engines"
    elif [ "$tkind" = "local-host" ]; then
      scan_local_target "$tname" "$raw_dir" "$engines"
    else
      scan_rootfs_target "$tname" "$tsrc" "$raw_dir" "$engines"
    fi
    idx=$((idx + 1))
  done

  emit_g 92 "正在產生 5 頁籤 HTML 報告與逐台差異比較..."
  write_tool_versions_json "${report_dir}/tool_versions.json" || _log_scan_warn "[WARN] 無法寫入 tool_versions.json"
  if is_offline; then offline_guard_stop; fi
  local rep_out="" rep_rc=0 warn_txt=""
  rep_out="$(python3 "${PACK_DIR}/report_gen.py" report "$report_dir" "$EXC_FILE" "$REPORT_ROOT" --ubuntu-db "${UCSS_UBUNTU_DB:-${CACHE_DIR}/ubuntu/status.sqlite}" 2>&1)" || rep_rc=$?
  rm -f "$scan_pid_file" 2>/dev/null || true
  if [ -n "$SCAN_WARN_LOG" ] && [ -s "$SCAN_WARN_LOG" ]; then
    warn_txt="$(cat "$SCAN_WARN_LOG")"
  fi
  [ -n "$SCAN_WARN_LOG" ] && rm -f "$SCAN_WARN_LOG"
  SCAN_WARN_LOG=""
  SCAN_USE_GAUGE=false

  if [ "$rep_rc" -ne 0 ] || [ ! -f "${report_dir}/report.html" ]; then
    local rep_err="報告產生失敗（exit ${rep_rc:-1}）"
    if [ -n "$summary_out" ]; then
      {
        [ -n "$warn_txt" ] && printf "%s\n" "$warn_txt"
        [ -n "$rep_out" ] && printf "%s\n" "$rep_out"
        printf "ERROR: %s\n" "$rep_err"
      } > "$summary_out"
    else
      [ -n "$rep_out" ] && printf "%s\n" "$rep_out" >&2
    fi
    printf 'ERROR: %s\n' "$rep_err" >&2
    emit_g 100 "掃描失敗：${rep_err}"
    return "${rep_rc:-1}"
  fi

  if [ -n "$summary_out" ]; then
    {
      [ -n "$warn_txt" ] && printf "%s\n" "$warn_txt"
      printf "%s\nREPORT_DIR=%s\n" "$rep_out" "$report_dir"
    } > "$summary_out"
  else
    printf "%s\nREPORT_DIR=%s\n" "$rep_out" "$report_dir"
  fi
  emit_g 100 "掃描完成。"
}

menu_preview() {
  local new_port
  new_port="$(tui_input "設定網頁預覽／管理介面 Port" "請輸入監聽埠號（1024–65535）：" "$PREVIEW_PORT")" || return 0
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
      read -r -p "請選擇 [1-2，預設 1]: " bsel || true
      bsel="${bsel:-1}"
    fi
    if [ "$bsel" = "2" ]; then
      bind_addr="0.0.0.0"
    fi
  fi

  local msg=""
  if [ "$has_console" = false ]; then
    msg="狀態：靜態報告預覽運行中（僅限本機 127.0.0.1，找不到 web_console.py）\n目錄：${REPORT_ROOT}\n埠號：${PREVIEW_PORT}\n\n基於安全考量，無認證靜態預覽僅綁定 127.0.0.1。\n若需從本機電腦連線，請透過 SSH 轉發：\n  ssh -L ${PREVIEW_PORT}:127.0.0.1:${PREVIEW_PORT} <USER>@<HOST>\n\n然後瀏覽器開啟：\n  http://127.0.0.1:${PREVIEW_PORT}/"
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
      cleanup_temps
    }
    if [ "$has_console" = true ]; then
      console_log="$(mktemp)"
      chmod 600 "$console_log" 2>/dev/null || true
      python3 "${PACK_DIR}/web_console.py" --bind "$bind_addr" --port "$PREVIEW_PORT" >"$console_log" 2>&1 &
      srv_pid=$!
      local i=0
      while [ "$i" -lt 50 ]; do
        if ! kill -0 "$srv_pid" 2>/dev/null; then
          break
        fi
        if grep -q "已啟動" "$console_log" 2>/dev/null; then
          if [ "$bind_addr" = "127.0.0.1" ] || grep -q "^ACCESS_TOKEN=" "$console_log" 2>/dev/null; then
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
      if [ "$bind_addr" != "127.0.0.1" ] && [ "$bind_addr" != "::1" ] && [ "$bind_addr" != "localhost" ]; then
        local access_tok short_tok_warn=""
        access_tok="$(awk -F= '/^ACCESS_TOKEN=/{print $2; exit}' "$console_log" 2>/dev/null || true)"
        [ -n "$access_tok" ] || access_tok="（請查看啟動日誌）"
        if grep -q "警告：對外開放時使用短於" "$console_log" 2>/dev/null; then
          short_tok_warn="\n⚠️ $(grep -m1 '警告：對外開放時使用短於' "$console_log")"
        fi
        msg="狀態：Web Console 管理介面運行中（對外綁定 ${bind_addr}）\n⚠️ 警告：HTTP 未加密，建議改用 SSH 通道連線。${short_tok_warn}\n區網網址：http://${ip}:${PREVIEW_PORT}/\n存取 Token（服務重新啟動後會更換）：${access_tok}\n\n若從本機電腦透過宿主機 SSH 轉發（如 LXD VM 情境），請在本機執行：\n  ssh -L ${PREVIEW_PORT}:${ip}:${PREVIEW_PORT} <USER>@<HOST>\n瀏覽器開啟：\n  http://127.0.0.1:${PREVIEW_PORT}/\n\n若直接從區網連線但無法開啟，請確認防火牆放行：\n  sudo ufw allow ${PREVIEW_PORT}/tcp\n（結束後移除：sudo ufw delete allow ${PREVIEW_PORT}/tcp）"
      else
        msg="狀態：Web Console 管理介面運行中（僅限本機 127.0.0.1）\n埠號：${PREVIEW_PORT}\n\n若從本機電腦透過 SSH 轉發，請執行：\n  ssh -L ${PREVIEW_PORT}:127.0.0.1:${PREVIEW_PORT} <USER>@<HOST>\n\n然後瀏覽器開啟：\n  http://127.0.0.1:${PREVIEW_PORT}/"
      fi
    else
      python3 -m http.server "$PREVIEW_PORT" --bind 127.0.0.1 -d "$REPORT_ROOT" >/dev/null 2>&1 &
      srv_pid=$!
      sleep 0.3
      if ! kill -0 "$srv_pid" 2>/dev/null; then
        wait "$srv_pid" 2>/dev/null || true
        tui_msg "啟動失敗" "無法在埠號 ${PREVIEW_PORT} 啟動網頁伺服器（可能埠號已被佔用）。"
        return 0
      fi
    fi
    trap cleanup_preview EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap 'exit 129' HUP
    local rendered ok_flag="--ok-button"
    [ "$TUI" = "dialog" ] && ok_flag="--ok-label"
    printf -v rendered '%b' "$msg"
    "$TUI" --title "網頁預覽／管理介面運行中" "$ok_flag" "停止服務並返回" --msgbox -- "$rendered" 24 80 || true
    cleanup_preview
    restore_default_traps
  else
    if [ "$has_console" = true ]; then
      if [ "$bind_addr" != "127.0.0.1" ] && [ "$bind_addr" != "::1" ] && [ "$bind_addr" != "localhost" ]; then
        printf "\n[Web Console 管理介面（%s:%s，按 Ctrl+C 停止）]\n" "$bind_addr" "$PREVIEW_PORT"
        printf "⚠️ 警告：HTTP 未加密，建議改用 SSH 通道連線。\n"
        if [ -n "${UCSS_WEB_TOKEN:-}" ] && [ "${#UCSS_WEB_TOKEN}" -lt 16 ]; then
          printf "⚠️ 警告：對外開放時使用短於 16 碼的自訂登入碼（目前 %s 碼）風險較高，建議至少 16 碼或留空自動生成。\n" "${#UCSS_WEB_TOKEN}"
        fi
        printf "區網網址：http://%s:%s/\n" "$ip" "$PREVIEW_PORT"
        printf "SSH 轉發指令：ssh -L %s:%s:%s <USER>@<HOST>\n瀏覽器開啟：http://127.0.0.1:%s/\n" "$PREVIEW_PORT" "$ip" "$PREVIEW_PORT" "$PREVIEW_PORT"
        printf "防火牆放行提醒：sudo ufw allow %s/tcp\n（結束後移除：sudo ufw delete allow %s/tcp）\n\n" "$PREVIEW_PORT" "$PREVIEW_PORT"
      else
        printf "\n[Web Console 管理介面（127.0.0.1:%s，按 Ctrl+C 停止）]\n" "$PREVIEW_PORT"
        printf "SSH 轉發指令：ssh -L %s:127.0.0.1:%s <USER>@<HOST>\n瀏覽器開啟：http://127.0.0.1:%s/\n\n" "$PREVIEW_PORT" "$PREVIEW_PORT" "$PREVIEW_PORT"
      fi
      python3 "${PACK_DIR}/web_console.py" --bind "$bind_addr" --port "$PREVIEW_PORT" || true
    else
      printf "\n[網頁預覽（僅限本機 127.0.0.1，按 Ctrl+C 停止）]\n%b\n" "$msg"
      python3 -m http.server "$PREVIEW_PORT" --bind 127.0.0.1 -d "$REPORT_ROOT" || true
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

SELECTED_HOST_ALIAS=""
select_single_host_menu() {
  local title="$1" prompt="$2"
  SELECTED_HOST_ALIAS=""
  local list_json=""
  list_json="$(python3 "${PACK_DIR}/collector.py" list --json 2>/dev/null || true)"
  local items_tsv=""
  items_tsv="$(python3 - "$list_json" <<'PY'
import json, sys
try:
    data = json.loads(sys.argv[1])
except Exception:
    data = {}
for h in data.get("hosts") or []:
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
    owner = f" ({h['owner']})" if h.get("owner") else ""
    st = "" if enabled else " [停用]"
    print(f"{alias}\t{target}{owner}{st}")
PY
)"
  if [ -z "$items_tsv" ]; then
    tui_msg "尚未新增主機" "目前主機清單為空，請先選擇「2) 新增主機」。"
    return 1
  fi
  if [ -n "$TUI" ]; then
    local -a menu_args=()
    local a d
    while IFS=$'\t' read -r a d; do
      [ -n "$a" ] || continue
      menu_args+=("$a" "$d")
    done <<< "$items_tsv"
    local sel="" rc=0
    sel="$("$TUI" --title "$title" --menu "$prompt" 20 80 10 "${menu_args[@]}" 3>&1 1>&2 2>&3)" || rc=$?
    [ "$rc" -eq 0 ] && [ -n "$sel" ] || return 1
    SELECTED_HOST_ALIAS="$sel"
    return 0
  else
    local -a aliases=()
    local idx=1 a d
    echo ""
    echo "=== ${title} ==="
    while IFS=$'\t' read -r a d; do
      [ -n "$a" ] || continue
      aliases+=("$a")
      printf "  %d) %s — %s\n" "$idx" "$a" "$d"
      idx=$((idx + 1))
    done <<< "$items_tsv"
    local pick=""
    read -r -p "${prompt} [1-$((idx - 1))，空白取消]: " pick || return 1
    [ -n "$pick" ] || return 1
    if ! [[ "$pick" =~ ^[0-9]+$ ]] || [ "$pick" -lt 1 ] || [ "$pick" -ge "$idx" ]; then
      echo "無效選項。"
      return 1
    fi
    SELECTED_HOST_ALIAS="${aliases[$((pick - 1))]}"
    return 0
  fi
}

select_os_family() {
  local title="$1" current="${2:-auto}"
  if [ -n "$TUI" ]; then
    local sel="" rc=0
    sel="$("$TUI" --title "$title" --default-item "$current" --menu "請選擇作業系統類型：" 15 72 4 \
      "auto"   "自動偵測（推薦）" \
      "debian" "Ubuntu / Debian（dpkg）" \
      "rhel"   "RHEL / Rocky / Alma（rpm）" \
      "alpine" "Alpine Linux（apk）" \
      3>&1 1>&2 2>&3)" || rc=$?
    [ "$rc" -eq 0 ] && [ -n "$sel" ] || return 1
    printf '%s' "$sel"
  else
    local sel=""
    echo "作業系統類型：1) auto  2) debian  3) rhel  4) alpine"
    read -r -p "請選擇 [1-4 或直接輸入名稱，預設 ${current}]: " sel || return 1
    case "${sel:-$current}" in
      1|auto)   printf 'auto' ;;
      2|debian) printf 'debian' ;;
      3|rhel)   printf 'rhel' ;;
      4|alpine) printf 'alpine' ;;
      *)        printf '%s' "${sel:-$current}" ;;
    esac
  fi
}

edit_host_menu() {
  select_single_host_menu "編輯主機" "請選擇要編輯的主機：" || return 0
  local target_alias="$SELECTED_HOST_ALIAS"
  while true; do
    local list_json="" host_tsv=""
    list_json="$(python3 "${PACK_DIR}/collector.py" list --json 2>/dev/null || true)"
    host_tsv="$(python3 - "$list_json" "$target_alias" <<'PY'
import json, sys
try:
    data = json.loads(sys.argv[1])
except Exception:
    data = {}
key = sys.argv[2]
for h in data.get("hosts") or []:
    if h.get("alias") == key or h.get("id") == key:
        fields = [
            str(h.get("alias") or ""),
            str(h.get("host") or ""),
            str(h.get("ssh_config_host") or ""),
            str(h.get("port") or 22),
            str(h.get("user") or ""),
            str(h.get("owner") or ""),
            str(h.get("ssh_key_path") or ""),
            str(h.get("proxy_jump") or ""),
            str(h.get("os_family") or "auto"),
            ",".join(h.get("app_paths") or []) if isinstance(h.get("app_paths"), list) else str(h.get("app_paths") or ""),
            str(h.get("notes") or ""),
            "1" if h.get("enabled", True) else "0",
            "__END__",
        ]
        print("\x1f".join(f.replace("\x1f", " ").replace("\r", " ").replace("\n", " ") for f in fields))
        break
PY
)"
    if [ -z "$host_tsv" ]; then
      tui_msg "找不到主機" "無法讀取主機「${target_alias}」的設定。"
      return 0
    fi
    local c_alias c_host c_cfg c_port c_user c_owner c_key c_jump c_os c_app c_notes c_en c_sentinel
    IFS=$'\x1f' read -r c_alias c_host c_cfg c_port c_user c_owner c_key c_jump c_os c_app c_notes c_en c_sentinel <<< "$host_tsv"
    local c_en_lbl="啟用中"
    [ "$c_en" = "0" ] && c_en_lbl="已停用"

    local fsel=""
    if [ -n "$TUI" ]; then
      fsel="$("$TUI" --title "編輯主機：${c_alias}" --menu "請選擇要修改的欄位：" 22 78 13 \
        "1"  "別名（alias）：${c_alias}" \
        "2"  "IP / FQDN（host）：${c_host:-<空>}" \
        "3"  "ssh_config_host：${c_cfg:-<空>}" \
        "4"  "SSH Port：${c_port}" \
        "5"  "SSH 帳號（user）：${c_user:-<空>}" \
        "6"  "負責人（owner）：${c_owner:-<空>}" \
        "7"  "SSH 私鑰路徑：${c_key:-<預設>}" \
        "8"  "跳板機（proxy_jump）：${c_jump:-<無>}" \
        "9"  "OS 類型（os_family）：${c_os}" \
        "10" "額外相依檔路徑：${c_app:-<無>}" \
        "11" "備註（notes）：${c_notes:-<無>}" \
        "12" "啟用／停用狀態：${c_en_lbl}" \
        "0"  "返回主機選單" \
        3>&1 1>&2 2>&3 || echo "0")"
    else
      echo ""
      echo "=== 編輯主機：${c_alias} ==="
      echo "  1) alias=${c_alias}  2) host=${c_host}  3) ssh_config_host=${c_cfg}"
      echo "  4) port=${c_port}    5) user=${c_user}  6) owner=${c_owner}"
      echo "  7) ssh_key_path=${c_key}  8) proxy_jump=${c_jump}  9) os_family=${c_os}"
      echo "  10) app_paths=${c_app}  11) notes=${c_notes}  12) 狀態=${c_en_lbl}  0) 返回"
      read -r -p "選擇要修改的欄位 [0-12]: " fsel || return 0
    fi

    local -a upd_args=()
    local new_val="" new_alias=""
    case "$fsel" in
      0|"") return 0 ;;
      1)
        new_val="$(tui_input "編輯別名（alias）" "主機別名（僅允許英數字 . _ -）：" "$c_alias")" || continue
        [ -n "$new_val" ] || continue
        upd_args=(--alias "$new_val")
        new_alias="$new_val"
        ;;
      2)
        new_val="$(tui_input "編輯 IP / FQDN" "IP 或 FQDN（改用 ssh_config_host 可留空）：" "$c_host")" || continue
        upd_args=(--host "$new_val")
        ;;
      3)
        new_val="$(tui_input "編輯 ssh_config_host" "對應 ~/.ssh/config Host（選填）：" "$c_cfg")" || continue
        upd_args=(--ssh-config-host "$new_val")
        ;;
      4)
        new_val="$(tui_input "編輯 SSH Port" "SSH Port（1–65535）：" "$c_port")" || continue
        new_val="${new_val:-22}"
        if ! [[ "$new_val" =~ ^[0-9]+$ ]] || [ "$new_val" -lt 1 ] || [ "$new_val" -gt 65535 ]; then
          tui_msg "SSH Port 格式錯誤" "SSH Port 必須為 1 至 65535 之間的整數（收到：${new_val}）。"
          continue
        fi
        upd_args=(--port "$new_val")
        ;;
      5)
        new_val="$(tui_input "編輯 SSH 帳號" "SSH 使用者名稱：" "$c_user")" || continue
        upd_args=(--user "$new_val")
        ;;
      6)
        new_val="$(tui_input "編輯負責人（owner）" "負責人或維運團隊（選填）：" "$c_owner")" || continue
        upd_args=(--owner "$new_val")
        ;;
      7)
        new_val="$(tui_input "編輯 SSH 私鑰路徑" "SSH 私鑰路徑（留空則使用系統預設）：" "$c_key")" || continue
        upd_args=(--ssh-key-path "$new_val")
        ;;
      8)
        new_val="$(tui_input "編輯跳板機（proxy_jump）" "ProxyJump（例如 user@bastion，留空取消）：" "$c_jump")" || continue
        upd_args=(--proxy-jump "$new_val")
        ;;
      9)
        new_val="$(select_os_family "編輯 OS 類型" "$c_os")" || continue
        upd_args=(--os-family "$new_val")
        ;;
      10)
        new_val="$(tui_input "編輯額外相依檔路徑" "逗號分隔絕對路徑（選填）：" "$c_app")" || continue
        upd_args=(--app-paths "$new_val")
        ;;
      11)
        new_val="$(tui_input "編輯備註（notes）" "主機用途說明（選填）：" "$c_notes")" || continue
        upd_args=(--notes "$new_val")
        ;;
      12)
        if [ "$c_en" = "1" ]; then
          tui_yesno "停用主機" "目前「${c_alias}」為啟用中，是否改為停用？" "改為停用" "取消" || continue
          upd_args=(--disabled)
        else
          tui_yesno "啟用主機" "目前「${c_alias}」為已停用，是否改為啟用？" "改為啟用" "取消" || continue
          upd_args=(--enabled)
        fi
        ;;
      *) continue ;;
    esac

    local upd_out="" upd_rc=0
    upd_out="$(python3 "${PACK_DIR}/collector.py" update "$target_alias" "${upd_args[@]}" 2>&1)" || upd_rc=$?
    if [ "$upd_rc" -eq 0 ]; then
      [ -n "$new_alias" ] && target_alias="$new_alias"
      tui_msg "更新成功" "$upd_out"
    else
      tui_msg "更新失敗" "$upd_out"
    fi
  done
}

menu_inventory() {
  while true; do
    local isel=""
    if [ -n "$TUI" ]; then
      isel="$("$TUI" --title "被掃描機器清單與 SSH 唯讀採集" --menu "清單檔案：${INVENTORY_FILE}\n（僅支援 SSH Key 驗證，遠端 100% 唯讀零寫入）" 18 78 7 \
        "1" "檢視主機清單" \
        "2" "新增主機（SSH Key / ProxyJump）" \
        "3" "編輯主機" \
        "4" "刪除主機" \
        "5" "測試 SSH 連線" \
        "6" "執行 SSH 唯讀採集（並可接續掃描）" \
        "0" "返回主選單" \
        3>&1 1>&2 2>&3 || echo "0")"
    else
      echo ""
      echo "=== 被掃描機器清單與 SSH 採集（${INVENTORY_FILE}）==="
      echo "  1) 檢視清單  2) 新增主機  3) 編輯主機  4) 刪除主機"
      echo "  5) 測試 SSH  6) 執行採集  0) 返回"
      read -r -p "選擇 [0-6]: " isel || return 0
    fi
    case "$isel" in
      0|"") return 0 ;;
      1)
        local list_out="" list_rc=0
        list_out="$(python3 "${PACK_DIR}/collector.py" list 2>&1)" || list_rc=$?
        if [ "$list_rc" -eq 0 ]; then
          tui_msg "被掃描機器清單" "$list_out"
        else
          tui_msg "讀取主機清單失敗" "$list_out"
        fi
        ;;
      2)
        local halias hhost hcfg hport huser hkey hjump hos howner happ hnotes add_out="" add_rc=0
        halias="$(tui_input "新增主機（1/11）" "主機別名 alias（必填，僅允許英數字 . _ -）：" "")" || continue
        [ -n "$halias" ] || continue
        hhost="$(tui_input "新增主機（2/11）" "IP 或 FQDN（若改用 ssh_config_host 可留空）：" "")" || continue
        hcfg="$(tui_input "新增主機（3/11）" "ssh_config_host（選填，對應 ~/.ssh/config Host）：" "")" || continue
        hport="$(tui_input "新增主機（4/11）" "SSH Port（1–65535，預設 22）：" "22")" || continue
        hport="${hport:-22}"
        if ! [[ "$hport" =~ ^[0-9]+$ ]] || [ "$hport" -lt 1 ] || [ "$hport" -gt 65535 ]; then
          tui_msg "SSH Port 格式錯誤" "SSH Port 必須為 1 至 65535 之間的整數（收到：${hport}）。"
          continue
        fi
        huser="$(tui_input "新增主機（5/11）" "SSH 使用者名稱（例如 ubuntu / ucss / rocky）：" "ubuntu")" || continue
        hkey="$(tui_input "新增主機（6/11）" "SSH 私鑰路徑（預設 ~/.ssh/id_ed25519）：" "~/.ssh/id_ed25519")" || continue
        hjump="$(tui_input "新增主機（7/11）" "ProxyJump 跳板機（選填，例如 user@bastion）：" "")" || continue
        hos="$(select_os_family "新增主機（8/11）" "auto")" || continue
        howner="$(tui_input "新增主機（9/11）" "負責人 owner（選填，例如 SRE-Team）：" "")" || continue
        happ="$(tui_input "新增主機（10/11）" "額外相依檔路徑（選填，逗號分隔絕對路徑）：" "")" || continue
        hnotes="$(tui_input "新增主機（11/11）" "主機用途說明（選填）：" "")" || continue
        add_out="$(python3 "${PACK_DIR}/collector.py" add \
          --alias "$halias" \
          --host "$hhost" \
          --ssh-config-host "$hcfg" \
          --port "${hport:-22}" \
          --user "$huser" \
          --ssh-key-path "$hkey" \
          --proxy-jump "$hjump" \
          --os-family "${hos:-auto}" \
          --owner "$howner" \
          --app-paths "$happ" \
          --notes "$hnotes" 2>&1)" || add_rc=$?
        if [ "$add_rc" -eq 0 ]; then
          tui_msg "新增成功" "$add_out"
        else
          tui_msg "新增失敗" "$add_out"
        fi
        ;;
      3)
        edit_host_menu
        ;;
      4)
        select_single_host_menu "刪除主機" "請選擇要刪除的主機：" || continue
        local del_alias="$SELECTED_HOST_ALIAS" del_out="" del_rc=0
        if tui_yesno --defaultno "確認刪除主機" "確定要從清單移除「${del_alias}」嗎？（不會刪除已採集的 collected 資料）"; then
          del_out="$(python3 "${PACK_DIR}/collector.py" delete "$del_alias" 2>&1)" || del_rc=$?
          if [ "$del_rc" -eq 0 ]; then
            tui_msg "刪除成功" "$del_out"
          else
            tui_msg "刪除失敗" "$del_out"
          fi
        fi
        ;;
      5)
        local test_args=() test_out="" test_rc=0
        if [ -n "$TUI" ]; then
          select_hosts_checklist "測試 SSH 連線" || continue
          test_args+=(--hosts "$SELECTED_HOSTS_CSV")
        else
          local thosts=""
          read -r -p "指定主機別名（逗號分隔；留空代表全部啟用主機）：" thosts || continue
          [ -n "$thosts" ] && test_args+=(--hosts "$thosts")
        fi
        test_out="$(python3 "${PACK_DIR}/collector.py" test "${test_args[@]}" 2>&1)" || test_rc=$?
        if [ "$test_rc" -eq 0 ]; then
          tui_msg "SSH 連線測試結果" "$test_out"
        else
          tui_msg "SSH 連線測試失敗（或部分主機無法連線）" "$test_out"
        fi
        ;;
      6)
        local col_args=(--json) col_json="" col_rc=0
        if [ -n "$TUI" ]; then
          select_hosts_checklist "執行 SSH 唯讀採集" || continue
          col_args+=(--hosts "$SELECTED_HOSTS_CSV")
        else
          local chosts=""
          read -r -p "指定主機別名（逗號分隔；留空代表全部啟用主機）：" chosts || continue
          [ -n "$chosts" ] && col_args+=(--hosts "$chosts")
        fi
        col_json="$(python3 "${PACK_DIR}/collector.py" collect "${col_args[@]}" 2>&1)" || col_rc=$?
        local parsed_info="" out_dir="" ok_cnt=0 parse_rc=0
        parsed_info="$(python3 - "$col_json" <<'PY' || parse_rc=$?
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
        [ "$parse_rc" -eq 0 ] || parsed_info=$'ERR\t0\t\n'"${col_json}"
        local hdr_line body_txt
        hdr_line="$(printf '%s\n' "$parsed_info" | head -n 1)"
        body_txt="$(printf '%s\n' "$parsed_info" | tail -n +2)"
        ok_cnt="$(printf '%s' "$hdr_line" | awk -F'\t' '{print $2}')"
        out_dir="$(printf '%s' "$hdr_line" | awk -F'\t' '{print $3}')"
        if [ "${ok_cnt:-0}" -gt 0 ] 2>/dev/null && [ -n "$out_dir" ]; then
          if any_tool_installed && tui_yesno "採集完成" "${body_txt}\n\n採集目錄：\n  ${out_dir}\n\n是否立即掃描這次採集的結果？\n連網模式：$(mode_label)" "立即掃描" "返回清單"; then
            # No engine prompt here: same default as `auto scan` & `auto collect --scan`, so missing ones are recorded as skipped.
            local scan_eng="trivy,grype,osv"
            if [ -n "$TUI" ]; then
              local sumf scan_ok=true
              sumf="$(mktemp)" || return 1
              _TEMP_PATHS+=("$sumf")
              if ! ( _TEMP_PATHS=(); restore_default_traps; run_scan_job "collected" "$out_dir" "$scan_eng" true "$sumf" ) | "$TUI" --title "正在掃描採集結果（請稍候）" --gauge "準備掃描..." 9 74 0; then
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
              local inv_scan_rc=0
              run_scan_job "collected" "$out_dir" "$scan_eng" false "" || inv_scan_rc=$?
              if [ "$inv_scan_rc" -ne 0 ]; then
                echo "[失敗] 採集後掃描未完成（exit ${inv_scan_rc}）。" >&2
              fi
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
      "請勾選這次要執行的工具（勾選尚未安裝的項目會記為略過）：" 16 80 4 \
      "trivy" "$trivy_desc" "$trivy_st" \
      "grype" "$grype_desc" "$grype_st" \
      "osv"   "$osv_desc"   "$osv_st" \
      3>&1 1>&2 2>&3 || true)"
    [ -n "$engines" ] || return 0
    local norm_tui_eng=""
    if ! norm_tui_eng="$(normalize_engines_csv "$engines")"; then
      tui_msg "無效的掃描引擎" "僅支援 trivy、grype、osv。"
      return 2
    fi
    engines="$norm_tui_eng"
    if [ -z "$(filter_installed_engines "$engines")" ]; then
      tui_msg "未選取可用工具" "您勾選的工具均尚未安裝，請先選擇「1) 安裝／更新掃描工具」完成安裝。"
      return 0
    fi
    local net="1"
    if is_offline; then
      net="2"
    else
      net="$("$TUI" --title "選擇連網模式" --menu "這次掃描要連網嗎？" 12 76 2 \
        "1" "線上：OSV 會把套件清單送到 api.osv.dev 查詢" \
        "2" "離線：各工具不連網，只用本機資料庫" \
        3>&1 1>&2 2>&3 || true)"
    fi
    [ -n "$net" ] || return 0
    local sumf scan_ok=true
    sumf="$(mktemp)"
    _TEMP_PATHS+=("$sumf")
    if ! ( _TEMP_PATHS=(); restore_default_traps; [ "$net" = "2" ] && export UCSS_OFFLINE=1; run_scan_job "$mode" "$path_arg" "$engines" true "$sumf" ) | "$TUI" --title "正在掃描（請稍候）" --gauge "準備掃描..." 9 74 0; then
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
    local tsel=""
    read -r -p "選擇 [1-3]: " tsel || return 0
    case "$tsel" in
      1) mode="collected"; read -r -p "請輸入資料夾路徑 [${COLLECTED_DIR}]: " path_arg || return 0; path_arg="${path_arg:-$COLLECTED_DIR}" ;;
      2) mode="tar"; read -r -p "請輸入 .tar 檔或資料夾路徑 [${IMAGES_DIR}]: " path_arg || return 0; path_arg="${path_arg:-$IMAGES_DIR}" ;;
      3) mode="local"; path_arg="/" ;;
      *) return 0 ;;
    esac
    echo "已安裝可用工具：${avail_default}"
    [ -x "${BIN_DIR}/osv-scanner" ] && [ ! -x "${BIN_DIR}/syft" ] && echo "  提示：osv 掃描離線資料夾時需搭配 Syft"
    read -r -p "工具（預設 ${avail_default}）: " engines || return 0
    engines="${engines:-$avail_default}"
    local norm_text_eng=""
    if ! norm_text_eng="$(normalize_engines_csv "$engines")"; then
      echo "ERROR: 無效的掃描引擎 '${engines}'（僅支援 trivy、grype、osv）。" >&2
      return 2
    fi
    engines="$norm_text_eng"
    if [ -z "$(filter_installed_engines "$engines")" ]; then
      echo "錯誤：所選工具均尚未安裝。"
      return 0
    fi
    local net="1"
    if is_offline; then
      net="2"
    else
      read -r -p "連網模式 1) 線上（OSV 會把套件清單送到 api.osv.dev） 2) 離線 [1]: " net || return 0
      net="${net:-1}"
      [ "$net" = "1" ] || [ "$net" = "2" ] || { echo "請輸入 1 或 2。"; return 0; }
    fi
    local scan_rc=0
    ( [ "$net" = "2" ] && export UCSS_OFFLINE=1; run_scan_job "$mode" "$path_arg" "$engines" false "" ) || scan_rc=$?
    if [ "$scan_rc" -ne 0 ]; then
      echo "[失敗] 掃描未完成（exit ${scan_rc}）。" >&2
    fi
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
    read -r -p "選擇 [1-3]: " xsel || return 0
  fi
  case "$xsel" in
    1) tui_msg "目前例外清單" "$(cat "$EXC_FILE")" ;;
    2)
      local xid xtgt xpkg xrsn xexp
      xid="$(tui_input "新增例外（1/5）" "CVE／編號（必填）：" "")" || return 0
      [ -n "$xid" ] || return 0
      xtgt="$(tui_input "新增例外（2/5）" "適用主機或映像（* 代表全部）：" "*")" || return 0
      xpkg="$(tui_input "新增例外（3/5）" "適用套件（* 代表全部）：" "*")" || return 0
      xrsn="$(tui_input "新增例外（4/5）" "理由：" "")" || return 0
      while true; do
        xexp="$(tui_input "新增例外（5/5）" "到期日 YYYY-MM-DD（選填，留空代表永不到期）：" "")" || return 0
        if python3 - "$xexp" <<'PY'
import re, sys
from datetime import datetime
s = (sys.argv[1] or "").strip()
if not s:
    sys.exit(0)
if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
    sys.exit(1)
try:
    datetime.strptime(s, "%Y-%m-%d")
    sys.exit(0)
except ValueError:
    sys.exit(1)
PY
        then
          xexp="$(python3 -c 'import sys; print(sys.argv[1].strip())' "$xexp")"
          break
        fi
        tui_msg "到期日格式錯誤" "到期日「${xexp}」不是有效的 YYYY-MM-DD 日期（例如 2026-12-31），請重新輸入或取消。"
      done
      python3 - "$EXC_FILE" "$xid" "$xtgt" "$xpkg" "$xrsn" "$xexp" <<'PY'
import json, os, sys, tempfile
fp, xid, xtgt, xpkg, xrsn, xexp = sys.argv[1:7]
with open(fp, "r", encoding="utf-8") as f:
    d = json.load(f)
d.setdefault("exceptions", []).append({"id": xid, "target": xtgt, "package": xpkg, "reason": xrsn, "expires": xexp})
fd, tmp_path = tempfile.mkstemp(prefix=".exc-", suffix=".tmp", dir=os.path.dirname(os.path.abspath(fp)))
try:
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(d, f, ensure_ascii=False, indent=2)
    os.replace(tmp_path, fp)
except Exception:
    try:
        os.unlink(tmp_path)
    except OSError:
        pass
    raise
PY
      tui_msg "已完成" "已新增例外：${xid}"
      ;;
    3)
      if tui_yesno --defaultno "確認清空" "確定要清空所有例外紀錄？"; then
        printf '{"exceptions": []}\n' > "$EXC_FILE"
        tui_msg "已完成" "例外清單已清空。"
      fi
      ;;
  esac
}

clean_incomplete_reports() {
  python3 - "$REPORT_ROOT" "$PACK_DIR" <<'PY'
import sys
report_root, pack_dir = sys.argv[1], sys.argv[2]
if pack_dir not in sys.path:
    sys.path.insert(0, pack_dir)
import report_gen
res = report_gen.clean_incomplete_reports(report_root)
deleted = res.get("deleted") or []
skipped = res.get("skipped_active") or []
msg = f"CLEAN_OK: incomplete ({report_root}, deleted={len(deleted)})"
if deleted:
    msg += "\n已刪除：" + ", ".join(deleted)
if skipped:
    msg += "\n已略過進行中：" + ", ".join(skipped)
print(msg)
PY
}

menu_clean() {
  local csel=""
  if [ -n "$TUI" ]; then
    csel="$("$TUI" --title "清除暫存與報告" --menu "只會清理下列項目（collected 與 images 不受影響）：" 16 78 4 \
      "1" "暫存工作區 (${WORK_DIR})" \
      "2" "全部歷史報告 (${REPORT_ROOT})" \
      "3" "離線資料庫快取 (${CACHE_DIR})" \
      "4" "中斷掃描殘留（reports/*/raw，避開完整報告與進行中任務）" \
      3>&1 1>&2 2>&3 || true)"
  else
    echo "1) 暫存 ${WORK_DIR}  2) 全部報告 ${REPORT_ROOT}  3) 快取 ${CACHE_DIR}  4) 中斷掃描殘留"
    read -r -p "選擇 [1-4]: " csel || return 0
  fi
  if [ "$csel" = "4" ]; then
    if tui_yesno --defaultno "確認清理中斷掃描殘留" "即將清理 ${REPORT_ROOT} 內無完整報告的殘留 raw/ 目錄。\n（完整報告與進行中的掃描任務不會受影響）\n\n確定繼續嗎？"; then
      local clean_msg=""
      clean_msg="$(clean_incomplete_reports)"
      tui_msg "已清除" "$clean_msg"
    fi
    return 0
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
  if tui_yesno --defaultno "確認刪除" "即將清空：${target}\n目前大小：${sz}\n\n確定刪除嗎？"; then
    rm -rf "${target:?}"/*
    if [ "$target" = "$CACHE_DIR" ]; then
      mkdir -p "$TRIVY_CACHE_DIR" "$GRYPE_DB_CACHE_DIR" "$OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"
    fi
    tui_msg "已清除" "已清空 ${target}"
  fi
}

show_welcome() {
  local info="歡迎使用 ucss-pack v${VERSION}（安裝路徑：${PACK_DIR}）\n\n【免責宣告】\n• 本工具由資褓儲存（DataSitter）整合製作，非 Canonical 官方認證或背書產品。\n• 僅作唯讀弱點盤點與輔助參考，不會自動修補、重開機或卸載核心模組。\n• 掃描結果受漏洞資料庫更新時間影響，重要決策請搭配官方安全公告複核。\n\n【工具說明與官方連結】\nCanonical 公告：\n  https://canonical.com/blog/canonical-launches-the-ubuntu-certified-security-scanner-program\n\n• Trivy（OS／容器／相依檔快掃，DB 約 1.9G）：\n  https://trivy.dev/  |  https://github.com/aquasecurity/trivy\n• Syft + Grype（標準 SBOM、EPSS/Risk、OpenVEX，DB 約 4.1G）：\n  https://github.com/anchore/syft  |  https://github.com/anchore/grype\n• OSV-Scanner（Python／Node 相依與修復建議，約 253M）：\n  https://google.github.io/osv-scanner/  |  https://github.com/google/osv-scanner"
  tui_msg "免責宣告與工具說明" "$info" 24 82 "進入主選單"
}

main_menu() {
  local ack_file="${WORK_DIR}/.welcome_ack"
  local ack_ver=""
  [ -f "$ack_file" ] && ack_ver="$(tr -d '[:space:]' < "$ack_file" 2>/dev/null || true)"
  if [ "${SKIP_WELCOME:-0}" != "1" ] && [ "$ack_ver" != "$VERSION" ]; then
    show_welcome
    printf '%s\n' "$VERSION" > "$ack_file" 2>/dev/null || true
  fi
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
      choice="$("$TUI" "${menu_opts[@]}" --menu "專案路徑：${PACK_DIR}\n工具版本：${ver_line}$(is_offline && printf '\\n連網模式：離線')" 21 78 9 \
        "1" "安裝／更新掃描工具與 ucss-pack" \
        "2" "被掃描機器清單與 SSH 唯讀採集" \
        "3" "開始掃描（瀏覽選取資料夾或 .tar）" \
        "4" "查看最近報告清單" \
        "5" "啟動網頁預覽／管理介面（可自訂 Port）" \
        "6" "管理例外／風險接受清單" \
        "7" "清除暫存、報告或快取" \
        "8" "工具說明／免責聲明" \
        "0" "離開" \
        3>&1 1>&2 2>&3)" || choice="0"
    else
      echo ""
      echo "=== ucss-pack v${VERSION}（${PACK_DIR}）==="
      echo "工具版本：${ver_line}"
      if is_offline; then echo "連網模式：離線"; fi
      echo "  1) 安裝／更新掃描工具與 ucss-pack  2) 被掃描機器清單與 SSH 採集"
      echo "  3) 開始掃描（資料夾 / .tar）       4) 查看最近報告清單"
      echo "  5) 啟動網頁預覽／管理介面          6) 管理例外清單"
      echo "  7) 清除暫存、報告或快取            8) 工具說明／免責聲明"
      echo "  0) 離開"
      read -r -p "請選擇 [0-8]: " choice || choice="0"
    fi
    case "$choice" in
      1) menu_update || true ;;
      2) menu_inventory || true ;;
      3) menu_scan || true ;;
      4) menu_reports ;;
      5) menu_preview ;;
      6) menu_exceptions ;;
      7) menu_clean ;;
      8) show_welcome ;;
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
import osv_db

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
    "osv_offline_db": osv_db.status(),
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
    incomplete)
      clean_incomplete_reports
      return 0
      ;;
    *)
      echo "ERROR: 無效的清理目標 '${what}'（僅允許 work、reports、cache 或 incomplete）。" >&2
      return 1
      ;;
  esac
  if [ -d "$target" ]; then
    rm -rf "${target:?}"/*
  fi
  if [ "$what" = "cache" ]; then
    mkdir -p "$TRIVY_CACHE_DIR" "$GRYPE_DB_CACHE_DIR" "$OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY" "${CACHE_DIR}/ubuntu"
  fi
  echo "CLEAN_OK: ${what} (${target})"
}

usage() {
  cat <<EOF
ucss-pack v${VERSION} — Ubuntu 多引擎弱點盤點工具包

用法：
  ./scanpack.sh [--skip-welcome]
      啟動藍白互動 TUI（無終端機或無 whiptail/dialog 時自動退回純文字選單）。

  ./scanpack.sh --help | -h
      顯示此說明並結束。

  ./scanpack.sh --version
      顯示版本編號（ucss-pack v${VERSION}）並結束。

  ./scanpack.sh web [--bind 127.0.0.1|0.0.0.0] [--port 18473] [--token TOKEN] [--allowed-host HOST]
      直接啟動零依賴 Web Console 管理介面。

  ./scanpack.sh auto <subcommand> [args...]
      非互動自動化介面（執行 ./scanpack.sh auto --help 查看所有子命令）。
EOF
}

auto_usage() {
  cat <<EOF
ucss-pack v${VERSION} — 非互動自動化（auto）子命令說明

用法：
  ./scanpack.sh auto status
      以 JSON 輸出目前版本、Git commit、已安裝工具版本、DB 狀態、報告/主機數量與磁碟用量。

  ./scanpack.sh auto self-update [--check]
      檢查或執行 git pull --ff-only 自我更新。

  ./scanpack.sh auto update [trivy,grype,osv,osv-db] [osv-db 類別...]
      安裝或更新指定掃描工具與離線資料庫（預設：trivy,grype,osv）。
      osv-db 為 OSV 離線資料庫（全部約 1.4 GB），要明確指定才下載；後方可接生態系類別
      （如 Ubuntu,PyPI 或 Ubuntu PyPI）僅下載選定類別。
      離線模式（UCSS_OFFLINE=1）下 update 與 self-update 會拒絕執行。

  ./scanpack.sh auto hosts <list|add|update|delete|test|collect> [args...]
      主機清單管理與 SSH 測試／採集代理入口（完整轉傳給 collector.py）。

  ./scanpack.sh auto collect [--hosts h1,h2] [--out DIR] [--allow-partial] [--json] [--scan] [--engines trivy,grype,osv] [--offline]
      執行唯讀 SSH 採集；加入 --allow-partial 時，只要至少 1 台主機成功即回傳 exit 0。
      加入 --scan 時會接續掃描採集結果，預設引擎為 trivy,grype,osv。

  ./scanpack.sh auto scan <local|collected|image|tar> [path|--latest] [engines] [--offline]
      執行掃描並產生 5 頁籤 HTML 報告。
      • local 模式 path 可省略（預設 /）
      • collected 模式支援 --latest 自動選取 ${COLLECTED_DIR} 下最新修改的採集批次目錄
      • image 與 tar 模式皆可掃描 .tar 檔或包含 .tar 的資料夾
      • engines 預設為 trivy,grype,osv
      • --offline（同 UCSS_OFFLINE=1）：各工具都設為離線，並攔截經由代理設定的 HTTP／HTTPS 連線，
        紀錄寫在報告的 raw/offline_guard.json。OSV 需要先下載離線資料庫（auto update osv-db）。

  ./scanpack.sh auto diff <base_dir_or_summary.json> <new_dir_or_summary.json> [out_dir]
      產生兩次掃描差異報告（diff.html、diff.csv）；若傳入報告目錄會自動補上 /summary.json。

  ./scanpack.sh auto clean <work|reports|cache|incomplete>
      安全清理指定目錄（incomplete 僅清理中斷掃描殘留的 reports/*/raw；絕不動到 collected/ 與 images/）。
EOF
}

find_latest_collected_dir() {
  python3 - "$COLLECTED_DIR" <<'PY'
import os, sys
root = sys.argv[1]
best_p, best_m = "", -1.0
if os.path.isdir(root):
    for entry in os.scandir(root):
        if entry.name.startswith(".") or not entry.is_dir():
            continue
        try:
            m = entry.stat().st_mtime
            if m > best_m:
                best_m = m
                best_p = entry.path
        except OSError:
            pass
print(best_p)
PY
}

# Non-interactive hooks & top-level CLI options
if [[ "${BASH_SOURCE[0]}" == "${0}" ]] && [ "${SCANPACK_LIB_ONLY:-0}" != "1" ]; then
case "${1:-}" in
  --help|-h|help)
    usage
    exit 0
    ;;
  --version|-V)
    printf 'ucss-pack v%s\n' "$VERSION"
    exit 0
    ;;
  --skip-welcome)
    SKIP_WELCOME=1
    shift
    if [ "$#" -gt 0 ]; then
      echo "ERROR: '--skip-welcome' 不支援搭配額外參數 '$1'。" >&2
      usage >&2
      exit 2
    fi
    main_menu
    exit 0
    ;;
  web)
    if [ -f "${PACK_DIR}/web_console.py" ]; then
      exec python3 "${PACK_DIR}/web_console.py" "${@:2}"
    else
      echo "ERROR: 找不到 ${PACK_DIR}/web_console.py。請暫時使用互動選單「5) 啟動網頁預覽／管理介面」。" >&2
      exit 1
    fi
    ;;
  auto)
    case "${2:-}" in
      ""|--help|-h|help)
        auto_usage
        [ -n "${2:-}" ] && exit 0 || exit 2
        ;;
      status)
        auto_status_json
        ;;
      self-update)
        if [ "${3:-}" = "--help" ] || [ "${3:-}" = "-h" ]; then
          echo "用法：./scanpack.sh auto self-update [--check]"
          exit 0
        elif [ "${3:-}" = "--check" ]; then
          chk_rc=0
          chk_msg="$(self_update_check 2>&1)" || chk_rc=$?
          printf "%s\n" "$chk_msg"
          [ "$chk_rc" -eq 0 ] || [ "$chk_rc" -eq 10 ]
        elif [ -n "${3:-}" ]; then
          echo "ERROR: 未知參數 '${3}'（僅支援 --check）。" >&2
          exit 2
        else
          self_update_run false
        fi
        ;;
      update)
        upd_tokens=()
        osv_db_args=()
        want_osv_db=false
        in_osv_ecos=false
        if [ "$#" -lt 3 ]; then
          upd_tokens=(trivy grype osv)
        else
          for arg in "${@:3}"; do
            if [ "$arg" = "--help" ] || [ "$arg" = "-h" ]; then
              echo "用法：./scanpack.sh auto update [trivy,grype,osv,osv-db] [osv-db 類別...]"
              exit 0
            fi
            if [[ "$arg" == -* ]]; then
              echo "ERROR: auto update 不支援的參數 '${arg}'。" >&2
              exit 2
            fi
            if [ "$in_osv_ecos" = true ]; then
              osv_db_args+=("$arg")
              continue
            fi
            IFS=',' read -r -a parts <<< "$arg"
            for tok in "${parts[@]}"; do
              [ -n "$tok" ] || continue
              case "$tok" in
                trivy|grype|osv) upd_tokens+=("$tok") ;;
                osv-db)
                  want_osv_db=true
                  in_osv_ecos=true
                  ;;
                *)
                  echo "ERROR: 無效的掃描引擎 '${tok}'（僅支援 trivy、grype、osv、osv-db）。" >&2
                  exit 2
                  ;;
              esac
            done
          done
        fi
        if [ "${#upd_tokens[@]}" -eq 0 ] && [ "$want_osv_db" != true ]; then
          echo "ERROR: 請指定至少一個有效引擎（trivy、grype、osv、osv-db）。" >&2
          exit 2
        fi
        refuse_if_offline "安裝／更新工具與資料庫" || exit 1
        if [ "$want_osv_db" = true ] && [ "${#osv_db_args[@]}" -gt 0 ]; then
          python3 - "$PACK_DIR" "${osv_db_args[@]}" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import osv_db
try:
    osv_db.resolve_ecosystems(sys.argv[2:])
except ValueError as exc:
    print(f"ERROR: {exc}", file=sys.stderr)
    sys.exit(2)
PY
        fi
        if [ "$want_osv_db" = true ]; then
          upd_tokens+=("osv-db")
        fi
        if [ "${#osv_db_args[@]}" -gt 0 ]; then
          _RUN_UPDATE_OSV_ECOS=("${osv_db_args[@]}")
        else
          _RUN_UPDATE_OSV_ECOS=()
        fi
        upd_rc=0
        run_update_selected "${upd_tokens[*]}" || upd_rc=$?
        _RUN_UPDATE_OSV_ECOS=()
        exit "$upd_rc"
        ;;
      hosts)
        if [ "$#" -lt 3 ]; then
          python3 "${PACK_DIR}/collector.py" --help
        else
          python3 "${PACK_DIR}/collector.py" "${@:3}"
        fi
        ;;
      collect)
        allow_partial=false
        want_json=false
        do_scan=false
        c_engines="trivy,grype,osv"
        col_args=()
        while [ "$#" -ge 3 ]; do
          arg="${3}"
          case "$arg" in
            --help|-h)
              echo "用法：./scanpack.sh auto collect [--hosts h1,h2] [--out DIR] [--allow-partial] [--json] [--scan] [--engines trivy,grype,osv] [--offline]"
              exit 0
              ;;
            --allow-partial)
              allow_partial=true
              shift
              ;;
            --json)
              want_json=true
              col_args+=("$arg")
              shift
              ;;
            --scan)
              do_scan=true
              shift
              ;;
            --scan=*)
              do_scan=true
              c_engines="${arg#--scan=}"
              shift
              ;;
            --engines)
              if [ "$#" -lt 4 ]; then
                echo "ERROR: '--engines' 需要指定引擎清單（例如 trivy,grype,osv）。" >&2
                exit 2
              fi
              c_engines="${4}"
              shift 2
              ;;
            --engines=*)
              c_engines="${arg#--engines=}"
              shift
              ;;
            --offline)
              export UCSS_OFFLINE=1
              shift
              ;;
            *)
              col_args+=("$arg")
              shift
              ;;
          esac
        done
        norm_c_engines=""
        if ! norm_c_engines="$(normalize_engines_csv "$c_engines")"; then
          echo "ERROR: 無效的掃描引擎 '${c_engines}'（僅支援 trivy、grype、osv，以逗號分隔）。" >&2
          exit 2
        fi
        c_engines="$norm_c_engines"
        if [ "$allow_partial" = true ] || [ "$do_scan" = true ]; then
          col_tmp="$(mktemp)"
          _TEMP_PATHS+=("$col_tmp")
          col_rc=0
          python3 "${PACK_DIR}/collector.py" collect "${col_args[@]}" >"$col_tmp" || col_rc=$?
          cat "$col_tmp"
          col_meta="$(python3 - "$col_tmp" "$want_json" <<'PY'
import json, re, sys
txt = open(sys.argv[1], encoding="utf-8", errors="replace").read()
want_json = sys.argv[2] == "true"
out_dir = ""
ok_cnt = 0
if want_json:
    try:
        d = json.loads(txt)
        out_dir = str(d.get("out_dir") or "")
        ok_cnt = int(d.get("success_count") or 0)
    except Exception:
        pass
else:
    m_dir = re.search(r"^輸出目錄：(.+)$", txt, re.MULTILINE)
    if m_dir:
        out_dir = m_dir.group(1).strip()
    m_cnt = re.search(r"成功\s+(\d+)\s+台", txt)
    if m_cnt:
        ok_cnt = int(m_cnt.group(1))
print(f"{ok_cnt}\t{out_dir}")
PY
)"
          rm -f "$col_tmp"
          c_ok_cnt="${col_meta%%$'\t'*}"
          c_out_dir="${col_meta#*$'\t'}"
          if [ "$col_rc" -ne 0 ]; then
            if [ "$allow_partial" = true ] && [ "${c_ok_cnt:-0}" -gt 0 ]; then
              col_rc=0
            else
              exit "$col_rc"
            fi
          fi
          if [ "$do_scan" = true ]; then
            if [ "${c_ok_cnt:-0}" -le 0 ] || [ -z "$c_out_dir" ]; then
              echo "ERROR: 採集未產生有效主機資料，無法執行掃描。" >&2
              exit 1
            fi
            run_scan_job "collected" "$c_out_dir" "$c_engines" false ""
          fi
        else
          python3 "${PACK_DIR}/collector.py" collect "${col_args[@]}"
        fi
        ;;
      scan)
        if [ "${3:-}" = "--help" ] || [ "${3:-}" = "-h" ] || [ -z "${3:-}" ]; then
          echo "用法：./scanpack.sh auto scan <local|collected|image|tar> [path|--latest] [engines] [--offline]"
          [ -n "${3:-}" ] && exit 0 || exit 2
        fi
        s_mode="${3}"
        case "$s_mode" in
          local|collected|image|tar) ;;
          *)
            echo "ERROR: 不支援的掃描模式 '${s_mode}'（僅支援 local、collected、image、tar）。" >&2
            exit 2
            ;;
        esac
        s_path=""
        s_engines="trivy,grype,osv"
        engines_set=false
        use_latest=false
        validate_engines_csv() {
          local raw="$1" tok
          local -a parts=()
          if [ -z "$raw" ] || [[ "$raw" == ,* ]] || [[ "$raw" == *, ]] || [[ "$raw" == *,,* ]]; then
            return 1
          fi
          IFS=',' read -r -a parts <<< "$raw"
          for tok in "${parts[@]}"; do
            case "$tok" in
              trivy|grype|osv) ;;
              *) return 1 ;;
            esac
          done
          return 0
        }
        for arg in "${@:4}"; do
          case "$arg" in
            --help|-h)
              echo "用法：./scanpack.sh auto scan <local|collected|image|tar> [path|--latest] [engines] [--offline]"
              exit 0
              ;;
            --offline)
              export UCSS_OFFLINE=1
              ;;
            --latest)
              use_latest=true
              if [ -n "$s_path" ]; then
                if validate_engines_csv "$s_path" && [ "$engines_set" = false ]; then
                  s_engines="$s_path"
                  engines_set=true
                  s_path=""
                else
                  echo "ERROR: '--latest' 不可與指定掃描路徑 '${s_path}' 同時使用。" >&2
                  exit 2
                fi
              fi
              ;;
            -*)
              echo "ERROR: auto scan 不支援的參數 '${arg}'。" >&2
              exit 2
              ;;
            *)
              if [ "$use_latest" = true ] && [ "$engines_set" = false ]; then
                s_engines="$arg"
                engines_set=true
              elif [ -z "$s_path" ]; then
                if [ "$s_mode" = "local" ] && { validate_engines_csv "$arg" || { [ "$arg" != "/" ] && [ ! -e "$arg" ]; }; }; then
                  s_path="/"
                  s_engines="$arg"
                  engines_set=true
                else
                  s_path="$arg"
                fi
              elif [ "$engines_set" = false ]; then
                s_engines="$arg"
                engines_set=true
              else
                echo "ERROR: auto scan 收到多餘的位置參數 '${arg}'。" >&2
                exit 2
              fi
              ;;
          esac
        done
        if ! validate_engines_csv "$s_engines"; then
          echo "ERROR: 無效的掃描引擎 '${s_engines}'（僅支援 trivy、grype、osv，以逗號分隔）。" >&2
          exit 2
        fi
        if [ "$use_latest" = true ]; then
          if [ "$s_mode" != "collected" ]; then
            echo "ERROR: '--latest' 僅適用於 collected 模式。" >&2
            exit 2
          fi
          s_path="$(find_latest_collected_dir)"
          if [ -z "$s_path" ]; then
            echo "ERROR: 在 ${COLLECTED_DIR} 下找不到任何採集批次目錄。" >&2
            exit 1
          fi
        elif [ "$s_mode" = "local" ] && [ -z "$s_path" ]; then
          s_path="/"
        fi
        if [ -z "$s_path" ]; then
          echo "ERROR: 模式 '${s_mode}' 必須指定掃描路徑（或於 collected 模式使用 --latest）。" >&2
          exit 2
        fi
        run_scan_job "$s_mode" "$s_path" "$s_engines" false ""
        ;;
      diff)
        if [ "${3:-}" = "--help" ] || [ "${3:-}" = "-h" ]; then
          echo "用法：./scanpack.sh auto diff <base_dir_or_summary.json> <new_dir_or_summary.json> [out_dir]"
          exit 0
        fi
        d_base="${3:-}"
        d_new="${4:-}"
        if [ -z "$d_base" ] || [ -z "$d_new" ]; then
          echo "ERROR: 用法：./scanpack.sh auto diff <base_dir_or_summary.json> <new_dir_or_summary.json> [out_dir]" >&2
          exit 2
        fi
        [ -d "$d_base" ] && d_base="${d_base%/}/summary.json"
        [ -d "$d_new" ] && d_new="${d_new%/}/summary.json"
        if [ ! -f "$d_base" ]; then
          echo "ERROR: 找不到基準報告檔案：${d_base}" >&2
          exit 1
        fi
        if [ ! -f "$d_new" ]; then
          echo "ERROR: 找不到最新報告檔案：${d_new}" >&2
          exit 1
        fi
        d_out="${5:-${REPORT_ROOT}/diff-$(date +%Y%m%d-%H%M%S)}"
        python3 "${PACK_DIR}/report_gen.py" diff "$d_base" "$d_new" "$d_out"
        ;;
      clean)
        if [ "${3:-}" = "--help" ] || [ "${3:-}" = "-h" ]; then
          echo "用法：./scanpack.sh auto clean <work|reports|cache|incomplete>"
          exit 0
        fi
        auto_clean_target "${3:-}"
        ;;
      *)
        echo "ERROR: Unknown auto action '${2:-}'（請執行 ./scanpack.sh auto --help 查看用法）。" >&2
        exit 2
        ;;
    esac
    exit 0
    ;;
  "")
    main_menu
    ;;
  *)
    echo "ERROR: 未知參數 '${1}'（請執行 ./scanpack.sh --help 查看用法）。" >&2
    usage >&2
    exit 2
    ;;
esac
fi
