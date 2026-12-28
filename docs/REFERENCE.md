# ucss-pack v0.3.9 — 技術參考 (Reference)

> 新手請先看 [README](../README.md) 或網頁主控台裡的「使用教學」。這份文件給需要完整選項與設計細節的人。
>
> This is the detailed reference. For a beginner walkthrough see the [README](../README.md).

A lightweight, **zero-Docker, zero-system-pollution, blue-TUI interactive** wrapper (`whiptail`/`dialog` kept on-screen via `--gauge`, plain-text fallback) and **zero-dependency Web Console** (`python3` stdlib) that lets you **choose** which of **Trivy**, **Syft + Grype**, and **OSV-Scanner** to install and run, collect OS/lockfile evidence from **remote hosts over read-only SSH** or **local/offline directories**, normalize findings, and produce a **single-file 5-tab HTML report** with **SVG donut charts, collapsible host cards, per-host diff (CVEs + package changes), and exception tracking**.

> **Zero hardcoding**: The tool never hardcodes specific CVE IDs or kernel module names. Works as any non-root user and from any clone directory.

## References

- Canonical Announcement: [Ubuntu Certified Security Scanner Program](https://canonical.com/blog/canonical-launches-the-ubuntu-certified-security-scanner-program)
- **Trivy**: [trivy.dev](https://trivy.dev/) / [GitHub](https://github.com/aquasecurity/trivy) — fast OS, container & lockfile scanning (`~1.9G` DB)
- **Syft + Grype**: [Syft](https://github.com/anchore/syft) / [Grype](https://github.com/anchore/grype) — standard SBOM, EPSS/Risk ranking & OpenVEX (`~4.1G` DB)
- **OSV-Scanner**: [Docs](https://google.github.io/osv-scanner/) / [GitHub](https://github.com/google/osv-scanner) — Python/Node lockfiles & guided remediation (`~253M` PyPI/npm DB)

---

## Features (Day 0 ～ Day 2)

- **Day 0 — Incremental Setup & Self-Update**
  - Auto-downloads official release binaries (`trivy`, `syft`, `grype`, `osv-scanner`) into `./bin/` with SHA256 checksum verification.
  - Checks upstream `releases/latest` and skips re-downloading when already up to date.
  - Centralizes vulnerability DB caches under `./cache/`.
  - **Self-Update**: Checks and pulls `ucss-pack` updates via `git pull --ff-only` (TUI menu `1 -> 2`, Web Console, or `./scanpack.sh auto self-update`).
- **Day 1 — Inventory, Read-Only SSH Collection & Unified Scanning**
  - Single interactive entrypoint: **`./scanpack.sh`** (no flags required), plus **`./scanpack.sh web`** for the Web Console.
  - **Host Inventory & Read-Only SSH Collector (`collector.py`)**: Manage targets in `inventory/hosts.json` (SSH Key only; supports `ssh_config_host` and `proxy_jump`), test SSH connectivity, and collect `/var/lib/dpkg/status`, RPM DB, APK DB, `/etc/os-release`, runtime kernel metadata, and app lockfiles with zero remote writes.
  - Supports **local host**, **collected offline directories** (Ubuntu/Debian/Rocky/Alpine + Python/Node lockfiles), and **Podman/Docker image archives (`.tar`)**.
  - Normalizes `UBUNTU-CVE-*` and `DEBIAN-CVE-*` prefixes to `CVE-*` for cross-tool consensus (`3/3`, `2/3`, `1/3`).
  - Generates a standalone, zero-build **5-tab `report.html`** + `findings.csv` + `summary.json` + `tool_versions.json` + `raw/`:
    1. Executive KPIs, traffic-light status cards & per-engine breakdown (`Trivy` / `Grype` / `OSV-Scanner`)
    2. Prioritized action plan (ordered by known-exploited/KEV → EPSS tier → severity → fixable; engine consensus does not affect order; shows 12 items, more if KEV items exceed 12; non-KEV items are listed in round-robin order across hosts) & per-host collapsible cards with per-engine counts
    3. Installed scanner engine versions (also shown in TUI), cross-tool consensus bar & blind-spot warnings
    4. Generic `lsmod` module search & engine-filterable findings table (`全部` | `Trivy` | `Grype` | `OSV` | `三工具共識`)
- **Day 2 — Zero-Dependency Web Console, Diff & Safe Cleanup**
  - **Zero-Dependency Web Console (`web_console.py` + `web/index.html`)**: Pure Python stdlib HTTP + JSON server for managing tools, hosts, SSH collection, scans, reports, exceptions, and cleanup. Binds `127.0.0.1:18473` by default (loopback no-token); a non-loopback bind such as `0.0.0.0` requires an access code (see **Remote access** below).
  - **Slim HTML & Lazy-Loaded Diff**: `report.html` stays lightweight by omitting the full `summary.json` blob and lazy-loading `./summary.json` + baseline `../<dir>/summary.json` on demand in the **與上次比較** tab (with per-engine diff filtering and offline file picker), alongside the non-interactive `auto diff` CLI (`diff.html`, `diff.csv`).
  - **Exceptions**: Record accepted/reviewed items in `exceptions/ignore.json` with reason and expiry date (transparently counted and toggleable in the HTML report).
  - **Safe Cleanup**: Interactive per-category cleanup (`work/`, `reports/`, `cache/`, and `incomplete` for interrupted scan leftovers `reports/*/raw` without touching complete reports or active scans) with size preview and `y/N` confirmation (`collected/` and `images/` are preserved).
  - **Automation Ready**: Includes non-interactive `auto status | self-update | update | hosts | collect | scan | diff | clean` CLI hooks for Cron / Systemd Timer, plus `--help`, `--version`, and `--skip-welcome`.

---

## Requirements

- Linux (`amd64`), Bash, `curl`, `tar`, `sha256sum`, `git`, `openssh-client`, `python3` (standard library only — zero pip dependencies)
- Node.js to run the full test suite (`python3 -m unittest discover -s tests`); Python 3.9+ to scan a single `.tar` file (uses `str.removesuffix`)
- Recommended disk space: `~8 GiB` free for local DB caches (Trivy `~1.9G`, Grype `~4.1G`, OSV lockfile DBs `~253M`, Canonical Ubuntu status index `~630 MB`)
- Internet access for initial binary download, DB updates, `self-update`, and OSV-Scanner API queries in online mode
- Extra `~1.4 GB` for the OSV offline databases (only if you run OSV in offline mode)

---

## Quick Start

```bash
chmod +x scanpack.sh collector.py report_gen.py web_console.py
./scanpack.sh                  # Interactive TUI (welcome screen shown once per version)
./scanpack.sh --skip-welcome   # Jump straight to the main menu
./scanpack.sh --help           # Show CLI help without entering TUI
./scanpack.sh --version        # Print ucss-pack v0.3.9
```

Follow the startup welcome screen (tracked in `work/.welcome_ack` per version) and the blue TUI menu:
1. Install / update selected tools & self-update `ucss-pack` (`git pull --ff-only`)
2. Host inventory & SSH read-only collection (`inventory/hosts.json` + `collector.py`, including add / edit / menu-select delete / test / collect)
3. Start a scan (guards against missing tools and single-host dirs; defaults to `collected/` for folders and `images/` for `.tar` archives)
4. List recent reports (`report.html` / `diff.html`)
5. Launch Web Console / report preview (customizable port, default `127.0.0.1:18473`; `0.0.0.0` auto-generates a 16-character access code; fallback HTTP preview binds `127.0.0.1` only)
6. Manage exceptions (`exceptions/ignore.json`)
7. Safe cleanup (`work/` / `reports/` / `cache/` / `incomplete` interrupted scan leftovers, defaults to No confirmation, keeping `collected/` and `images/` untouched)
8. View tool info & disclaimer
0. Exit

### Launching the Web Console Directly

```bash
# Default: bind 127.0.0.1:18473 (loopback, no token required)
./scanpack.sh web

# Forward from your workstation via SSH tunnel:
ssh -L 18473:127.0.0.1:18473 <USER>@<HOST>
# Then open http://127.0.0.1:18473/

# LAN / remote access (see below; prefer the SSH tunnel above)
./scanpack.sh web --bind 0.0.0.0 --port 18473

# Set a fixed access token via UCSS_WEB_TOKEN (recommended over --token CLI flag to avoid ps exposure)
UCSS_WEB_TOKEN="replace-with-16-plus-chars-token" ./scanpack.sh web --bind 0.0.0.0 --port 18473

# Also accept a DNS name (or NAT address) in the browser's Host header
./scanpack.sh web --bind 0.0.0.0 --allowed-host scanner.example.test
```

#### Remote access

- **Access code**: a non-loopback bind without `--token` or `UCSS_WEB_TOKEN` generates a new 16-character code at each start, printed as `ACCESS_TOKEN=...`. It stays valid while that server runs.
- **`UCSS_WEB_TOKEN`**: set this environment variable (or `--token`) to supply a fixed access code instead of auto-generating one. If a custom token shorter than 16 characters is used on a non-loopback bind (e.g. `0.0.0.0`), the startup banner and TUI emit a security warning recommending at least 16 characters or leaving it unset to auto-generate.
- **HTTP is not encrypted**: prefer the default `127.0.0.1` bind with an SSH tunnel (`ssh -L`).
- **`--allowed-host HOST`**: requests are rejected (403) unless the `Host` header is `localhost`, `127.0.0.1`, `::1`, the server IP the connection arrived on, or a value given here. Use it for DNS names or NAT addresses; repeat the option or separate values with commas (no port).

---

## 離線模式

啟用方式（效果相同）：`--offline`、網頁「啟動掃描」勾選「離線模式」、文字選單掃描時選「離線」、環境變數 `UCSS_OFFLINE=1`。`UCSS_OFFLINE` 填了看不懂的值時會直接停止，不會改用線上掃描。網頁與文字選單的「採集後掃描」預設是線上。

- 各工具都設為離線（Trivy、Syft、Grype、OSV-Scanner 各自的離線設定）。
- 掃描期間另外啟動只聽 `127.0.0.1` 的攔截程式（`offline_guard.py`），拒絕並記錄經由代理設定的 HTTP／HTTPS 連線（只記主機、埠、時間），結果寫在 `raw/offline_guard.json` 並顯示在報告上方。攔截程式啟動失敗時掃描會中止。
- 這不是網路層的封鎖：不理會代理設定的連線攔不到。需要更嚴格的保證時，請另以防火牆或實體隔離處理。
- OSV-Scanner 需要先在可連網時下載離線資料庫：`./scanpack.sh auto update osv-db`（約 1.4 GB，逐一核對 MD5）。若只需特定生態系，可指定類別縮小下載範圍，例如 `./scanpack.sh auto update osv-db Ubuntu,PyPI`（或以空白分隔 `Ubuntu PyPI`，支援 `Ubuntu`、`Debian`、`Rocky Linux`、`Red Hat`、`AlmaLinux`、`Alpine`、`PyPI`、`npm`、`Go`、`Maven`、`crates.io`、`RubyGems`、`Packagist`、`NuGet`）。缺資料庫時 OSV 會略過，該主機顯示「掃描不完整」。掃描前會先依主機套件清單做一份暫時的精簡資料庫（比對結果不變、記憶體用量大幅減少），掃完即刪。
- 離線模式下 `auto update` 與 `self-update`（含 `--check`）會拒絕執行。SSH 採集屬內部連線，不受影響。
- 離線掃描含 Java（JAR）的內容需要 Trivy 的 Java 資料庫；`./scanpack.sh auto update` 會一併下載。更新彙整若顯示該項失敗，請重跑一次，否則 Trivy 可能失敗並顯示「掃描不完整」。

## Canonical Ubuntu Data & Fix Status

`ucss-pack` uses Canonical's official OSV data to decide the fix status of Ubuntu system (deb) packages.

- **Source**: `https://security-metadata.canonical.com/osv/osv-all.tar.xz` (download `~74 MB`, local index `~630 MB` at `cache/ubuntu/status.sqlite`). Updating needs extra temporary space because the old index is kept until the new one is ready.
- **Update**: runs together with **安裝／更新工具與 DB** (Web Console), TUI `1 -> 1`, or `./scanpack.sh auto update`. If only the index update fails, a warning is shown and the existing index is kept.
- **Offline use**: scanning and report generation only read the local index; they do not contact Canonical. For the other tools see **離線模式** above.

```bash
./scanpack.sh auto update            # tools, engine DBs and the Canonical index
python3 ubuntu_status.py update      # Canonical index only
python3 ubuntu_status.py info        # show index status and data date
```

| Status | Report label | Meaning for Ubuntu deb packages |
|---|---|---|
| `available` | 一般更新可修 | A newer fixed version is available from regular (non-Pro) updates |
| `pro` | 需 Ubuntu Pro | A newer fixed version is available only through Ubuntu Pro |
| `none` | 目前沒有修補 | Canonical lists the CVE for this package but no fixed version |
| `unknown` | 未確認 | Could not be determined (e.g. index missing or damaged, release unknown, no matching record). **This does not mean there is no fix** |
| `not_affected` | 官方判定已修補 | The installed version is already at or above the official fixed version |

Canonical data covers Ubuntu only. For non-Ubuntu hosts (and non-deb packages) the scanner engines' results are used.

### 嚴重度來源、已撤銷 CVE 與新舊報告比較限制

- **嚴重度來源（`SeveritySource`）**：Ubuntu 套件（`deb`）優先採用 Canonical 官方評級（可能與 NVD CVSS 分數不同），若 Canonical 為 `untriaged` 或無紀錄則依序退回掃描引擎；非 Ubuntu 套件（RPM、APK、PyPI、npm 等）採固定順序 `Grype > Trivy > OSV`。報告明細與 `findings.csv` 最後一欄（`SeveritySource`）皆標示等級來源。
- **已撤銷 CVE**：OSV 標記已撤銷（`withdrawn` 或 `Rejected reason`／`** REJECT **`）且無其他有效群組或引擎回報之項目，不計入待處理數量與主機燈號，另外於 KPI 列出筆數並可於明細篩選「已撤銷 CVE（不計入待處理）」查看（`findings.csv` 中 `FixStatus` 為 `rejected`）。
- **新舊報告比較限制**：評級方式變更（`schema_version=3`）後，與舊版報告（`schema_version < 3`）不可直接比較，系統會顯示提醒並停止比較；預設比較基準優先選擇同掃描模式（線上對線上、離線對離線）的報告，若跨線上／離線比較會顯示提醒。

> **Upgrading from an older version**: run **安裝／更新工具與 DB** once to build the official index, then scan again. Until then Ubuntu system packages show **未確認**. v0.3.5 also needs Trivy 0.63 or newer, so update the tools before scanning.

### 客戶是否已啟用 Ubuntu Pro

報告的主機清單有「Ubuntu Pro」欄，總覽有台數摘要，「需 Ubuntu Pro」的建議文字會依狀態調整（啟用、直接更新、開啟 ESM、續約）。

- 採集為唯讀：不執行 `pro`／`ua` 指令、不在標的主機寫檔。由 `pro_probe.py` 在標的主機上先篩選，只回傳用戶端版本、是否啟用、到期日、`esm-infra`／`esm-apps` 狀態與判斷依據；這項採集不會帶出帳號、合約或 token。
- 自訂的 `app_paths` 會整包帶回，內容由使用者負責。工具會排除 Pro 用戶端的資料、憑證與 log（含經由符號連結），但請不要填 `/etc`、`/var` 這類大範圍路徑。
- 「未確認」不代表未啟用。標的沒有 `python3`、資料不足，或採集資料是舊版（需重新採集）時都會顯示未確認。
- 到期日以採集日期比對；一般帳號讀不到到期日時只顯示「已啟用」。
- Rocky、Alpine 與容器映像顯示「不適用」。

### Host Inventory (`inventory/hosts.json`)

Copy `inventory/hosts.example.json` to `inventory/hosts.json` or manage entries via TUI option `2` / `collector.py`:

- **SSH Key authentication only**: passwords are never stored or accepted.
- **`ssh_config_host`**: optional alias matching `~/.ssh/config` (`Host ...`).
- **`proxy_jump`**: optional bastion jump host (e.g., `bastion@192.0.2.1`) passed via `-J`.

```bash
python3 collector.py list
python3 collector.py add --alias demo-u24 --host 192.0.2.10 --user ubuntu --ssh-key-path ~/.ssh/id_ed25519
python3 collector.py add --alias demo-jump --host 198.51.100.20 --user rocky --proxy-jump bastion@192.0.2.1 --os-family rhel
python3 collector.py test
python3 collector.py collect
```

### Non-Interactive `auto` CLI & Cron Example (Day 2 Automation)

Available top-level flags and `auto` subcommands (`./scanpack.sh --help` / `./scanpack.sh auto --help`):

- `scanpack.sh --help | -h` — Print top-level CLI usage and exit 0
- `scanpack.sh --version` — Print `ucss-pack v0.3.9` and exit 0
- `scanpack.sh --skip-welcome` — Skip the first-run welcome dialog and open the main menu directly
- `scanpack.sh auto --help` — Print `auto` subcommand usage and exit 0
- `scanpack.sh auto status` — Print JSON status (version, git commit, installed tools, DB metadata, report/host counts, disk usage)
- `scanpack.sh auto self-update [--check]` — Check or apply `git pull --ff-only` update
- `scanpack.sh auto update [trivy,grype,osv,osv-db] [osv-db ecosystems...]` — Download/update scanner binaries, DBs and the Canonical Ubuntu status index (exits non-zero if any item fails, `2` on unknown engine/flag). `osv-db` (~1.4 GB full, not part of the default) downloads OSV offline databases; you can pass specific ecosystems after `osv-db`, e.g. `./scanpack.sh auto update osv-db Ubuntu,PyPI` or `./scanpack.sh auto update osv-db Ubuntu PyPI`. See **離線模式**
- `scanpack.sh auto hosts <list|add|update|delete|test|collect> [args...]` — Unified proxy to `collector.py` for host inventory & SSH management
- `scanpack.sh auto collect [--hosts h1,h2] [--out DIR] [--allow-partial] [--json] [--scan] [--engines trivy,grype,osv] [--offline]` — Run read-only SSH collection via `collector.py` (`--allow-partial` returns exit 0 if at least 1 host succeeds). Add `--scan` to scan collected data immediately afterwards; `--engines` selects which engines to run (default `trivy,grype,osv`), and `--offline` forces offline scan mode (e.g. `./scanpack.sh auto collect --allow-partial --scan --engines trivy,grype --offline`).
- `scanpack.sh auto scan <local|collected|image|tar> [path|--latest] [engines] [--offline]` — Run scan (`collected` supports `--latest` to pick the newest batch dir under `collected/`; `image` and `tar` are aliases for container `.tar` scanning). A listed engine that is not installed is recorded as skipped and the host is not reported as 正常. `--offline` (same as `UCSS_OFFLINE=1`) does not just label the report; see **離線模式**.
- `scanpack.sh auto diff <base_dir_or_summary.json> <new_dir_or_summary.json> [out_dir]` — Generate `diff.html` and `diff.csv` (auto-appends `/summary.json` when given report directories)
- `scanpack.sh auto clean <work|reports|cache|incomplete>` — Clean selected directory (`incomplete` removes only interrupted scan leftovers `reports/*/raw` without a complete `summary.json` + `report.html`, skipping active scans and symlinks; `collected/` and `images/` untouched; `cache` recreates `cache/{trivy,grype,osv,ubuntu}` and removes the Canonical index so update again)

```cron
0 3 * * 1 /path/to/scanpack/scanpack.sh auto update >> /var/log/scanpack.log 2>&1
15 3 * * 1 /path/to/scanpack/scanpack.sh auto collect --allow-partial >> /var/log/scanpack.log 2>&1
30 3 * * 1 /path/to/scanpack/scanpack.sh auto scan collected --latest trivy,grype,osv >> /var/log/scanpack.log 2>&1
```

---

## Limitations & Safety Notes

- Read-only assessment tool: does **not** automatically patch packages, unload kernel modules, or reboot hosts.
- Cannot eliminate zero-day advisory database lag; always update DBs before critical audits.
- Never commit `bin/`, `cache/`, `reports/`, `work/`, `collected/`, `images/`, `inventory/hosts.json`, or live `exceptions/ignore.json` containing internal host data.
