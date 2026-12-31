# ucss-pack v0.3.9 技術參考

第一次使用請看 [README](../README.md) 或網頁主控台的「使用教學」。這份文件列出完整選項，並說明報告的判定方式。

> This is the detailed reference, in Traditional Chinese. Command names, options and file names are kept in English.

ucss-pack 用 Bash 和 Python 標準函式庫寫成，不需要 Docker，也不用另外安裝 Python 套件。一般使用者帳號就能執行，放在哪個資料夾都可以。掃描工具由 Trivy、Syft + Grype、OSV-Scanner 組成，可以只選其中幾套。

## 執行環境

- Linux（`amd64`）、Bash、`curl`、`tar`、`sha256sum`、`git`、`openssh-client`、`python3`
- 掃描單一 `.tar` 檔需要 Python 3.9 以上（用到 `str.removesuffix`）
- 執行完整測試（`python3 -m unittest discover -s tests`）另外需要 Node.js
- 第一次下載工具、更新資料庫、`self-update`，以及線上模式的 OSV-Scanner 查詢都要能上網

可用空間建議留 `~8 GiB`：

| 資料庫 | 大小 |
|---|---|
| Trivy | `~1.9G` |
| Grype | `~4.1G` |
| OSV（PyPI／npm） | `~253M` |
| Canonical Ubuntu 修補狀態索引 | `~630 MB` |
| OSV 離線資料庫（離線模式要用 OSV 才需要） | 另加 `~1.4 GB` |

## 啟動

```bash
chmod +x scanpack.sh collector.py report_gen.py web_console.py
./scanpack.sh                  # 文字選單（每個版本第一次會顯示歡迎畫面）
./scanpack.sh --skip-welcome   # 直接進主選單
./scanpack.sh --help           # 顯示指令說明，不進選單
./scanpack.sh --version        # 顯示 ucss-pack v0.3.9
```

歡迎畫面看過的紀錄存在 `work/.welcome_ack`。文字選單用 `whiptail` 或 `dialog` 顯示，兩者都沒有時改用純文字。

| 選項 | 功能 |
|---|---|
| 1 | 安裝或更新掃描工具，以及更新 `ucss-pack` 本身（`git pull --ff-only`） |
| 2 | 主機清單與 SSH 採集：新增、編輯、刪除、測試連線、採集 |
| 3 | 開始掃描。資料夾預設找 `collected/`，`.tar` 預設找 `images/` |
| 4 | 列出最近的報告（`report.html`／`diff.html`） |
| 5 | 啟動網頁主控台，可改埠號，預設 `127.0.0.1:18473` |
| 6 | 管理例外清單（`exceptions/ignore.json`） |
| 7 | 清理檔案，預設選「否」 |
| 8 | 工具資訊與免責聲明 |
| 0 | 離開 |

掃描工具從官方發行頁下載到 `./bin/`，會核對 SHA256，已是最新版就不重新下載。漏洞資料庫放在 `./cache/`。

## 網頁主控台

```bash
# 預設只聽 127.0.0.1:18473，不用登入
./scanpack.sh web

# 在你的電腦建立 SSH 通道，再開 http://127.0.0.1:18473/
ssh -L 18473:127.0.0.1:18473 <USER>@<HOST>

# 開放給其他電腦連線（建議優先用上面的 SSH 通道）
./scanpack.sh web --bind 0.0.0.0 --port 18473

# 用 UCSS_WEB_TOKEN 指定固定登入碼（用 --token 的話，ps 看得到登入碼）
UCSS_WEB_TOKEN="replace-with-16-plus-chars-token" ./scanpack.sh web --bind 0.0.0.0 --port 18473

# 允許用網域名稱（或 NAT 位址）開啟
./scanpack.sh web --bind 0.0.0.0 --allowed-host scanner.example.test
```

### 開放遠端連線

- **登入碼**：開放給其他電腦連線，又沒有指定 `--token` 或 `UCSS_WEB_TOKEN` 時，每次啟動都會產生新的 16 碼登入碼，顯示為 `ACCESS_TOKEN=...`，服務停止前都有效。
- **固定登入碼**：用 `UCSS_WEB_TOKEN` 或 `--token` 指定。開放連線時如果少於 16 碼，啟動畫面和文字選單會顯示安全警告。
- **沒有加密**：主控台走 HTTP。建議維持預設的 `127.0.0.1`，再用 `ssh -L` 連線。
- **`--allowed-host HOST`**：瀏覽器送來的 `Host` 必須是 `localhost`、`127.0.0.1`、`::1`、這條連線所到達的伺服器 IP，或這裡指定的名稱，否則回 403。可重複指定，也可以用逗號分隔，不用加埠號。

## 主機清單與 SSH 採集

主機清單存在 `inventory/hosts.json`。可以從 `inventory/hosts.example.json` 複製一份來改，也可以用文字選單第 2 項、網頁或 `collector.py` 管理。

- 只能用 SSH 金鑰登入，不接受也不儲存密碼。
- `ssh_config_host`：選填，對應 `~/.ssh/config` 裡的 `Host` 名稱。
- `proxy_jump`：選填，跳板機（例如 `bastion@192.0.2.1`），會用 `-J` 帶入。

```bash
python3 collector.py list
python3 collector.py add --alias demo-u24 --host 192.0.2.10 --user ubuntu --ssh-key-path ~/.ssh/id_ed25519
python3 collector.py add --alias demo-jump --host 198.51.100.20 --user rocky --proxy-jump bastion@192.0.2.1 --os-family rhel
python3 collector.py test
python3 collector.py collect
```

採集會讀取 `/var/lib/dpkg/status`、RPM 或 APK 資料庫、`/etc/os-release`、執行中的核心資訊，以及指定的應用程式套件清單檔。過程中不會在對方主機寫入檔案。

可以掃描的來源有掃描機本身、採集回來的資料夾（Ubuntu、Debian、Rocky、Alpine，以及 Python／Node.js 套件清單檔），還有 Podman／Docker 映像檔（`.tar`）。

## `auto` 指令

`auto` 開頭的指令不會跳出選單，適合排程使用。完整用法可執行 `./scanpack.sh auto --help`。

| 指令 | 用途 |
|---|---|
| `auto status` | 用 JSON 顯示版本、commit、已裝工具、資料庫資訊、報告與主機數量、磁碟用量 |
| `auto self-update [--check]` | 更新 `ucss-pack`；加 `--check` 只檢查 |
| `auto update [trivy,grype,osv,osv-db] [類別...]` | 更新掃描工具、資料庫和 Canonical 索引 |
| `auto hosts <list\|add\|update\|delete\|test\|collect> [args...]` | 管理主機清單與 SSH，參數和 `collector.py` 相同 |
| `auto collect [--hosts h1,h2] [--out DIR] [--allow-partial] [--json] [--scan] [--engines trivy,grype,osv] [--offline]` | 用 SSH 採集 |
| `auto scan <local\|collected\|image\|tar> [path\|--latest] [engines] [--offline]` | 掃描 |
| `auto diff <舊報告> <新報告> [out_dir]` | 比較兩份報告，產生 `diff.html` 和 `diff.csv` |
| `auto clean <work\|reports\|cache\|incomplete>` | 清理指定的資料夾 |

補充說明：

- **`auto update`**：任何一項失敗，結束碼就不是 0；工具名稱或參數打錯則是 `2`。`osv-db` 約 1.4 GB，預設不下載。
- **`auto collect`**：加上 `--allow-partial`，只要有一台成功，結束碼就是 0。加上 `--scan` 會在採集後接著掃描，`--engines` 指定要用的工具（預設三套都用），`--offline` 強制用離線模式。例如 `./scanpack.sh auto collect --allow-partial --scan --engines trivy,grype --offline`。
- **`auto scan`**：`collected --latest` 會選 `collected/` 裡最新的一批。`image` 和 `tar` 是同一個功能。指定的工具如果沒安裝，會記為略過，主機也不會顯示「正常」。
- **`auto diff`**：可以給報告資料夾或 `summary.json` 的路徑。
- **`auto clean`**：不會動到 `collected/` 和 `images/`。`incomplete` 只清掉中斷掃描留下的 `reports/*/raw`，完整報告、進行中的掃描和符號連結都會跳過。`cache` 會連 Canonical 索引一起清掉，之後要重新更新。

每週一凌晨自動執行的 cron 範例：

```cron
0 3 * * 1 /path/to/scanpack/scanpack.sh auto update >> /var/log/scanpack.log 2>&1
15 3 * * 1 /path/to/scanpack/scanpack.sh auto collect --allow-partial >> /var/log/scanpack.log 2>&1
30 3 * * 1 /path/to/scanpack/scanpack.sh auto scan collected --latest trivy,grype,osv >> /var/log/scanpack.log 2>&1
```

## 離線模式

以下四種方式效果相同：指令加 `--offline`、網頁「啟動掃描」勾選「離線模式」、文字選單掃描時選「離線」，或設定環境變數 `UCSS_OFFLINE=1`。`UCSS_OFFLINE` 填了看不懂的值會直接停止，不會改用線上掃描。網頁和文字選單的「採集後掃描」預設是線上。

離線時，Trivy、Syft、Grype、OSV-Scanner 都會用各自的離線設定執行。掃描期間還會啟動一個只聽 `127.0.0.1` 的攔截程式（`offline_guard.py`），擋下經由代理設定的 HTTP／HTTPS 連線，並記錄主機、埠號和時間。結果存在 `raw/offline_guard.json`，報告上方也會顯示。攔截程式啟動失敗的話，掃描會中止。

它不是網路層的封鎖，不理會代理設定的連線攔不到。需要更嚴格的保證，請另外用防火牆或實體隔離。

其他注意事項：

- **OSV 離線資料庫**：先在能連網時執行 `./scanpack.sh auto update osv-db`（約 1.4 GB，逐一核對 MD5）。缺少時會略過 OSV，該主機顯示「掃描不完整」。
- **只下載部分類別**：例如 `./scanpack.sh auto update osv-db Ubuntu,PyPI`，也可以用空白分隔。可用類別有 `Ubuntu`、`Debian`、`Rocky Linux`、`Red Hat`、`AlmaLinux`、`Alpine`、`PyPI`、`npm`、`Go`、`Maven`、`crates.io`、`RubyGems`、`Packagist`、`NuGet`。
- **記憶體**：掃描前會依主機的套件清單做一份暫時的精簡資料庫，掃完就刪。比對結果不變，記憶體用量會大幅減少。
- **Java（JAR）**：需要 Trivy 的 Java 資料庫，`./scanpack.sh auto update` 會一起下載。更新彙整顯示這一項失敗時請再跑一次，否則 Trivy 可能失敗，並顯示「掃描不完整」。
- **更新指令**：離線模式下，`auto update` 和 `self-update`（含 `--check`）會拒絕執行。SSH 採集是內部連線，不受影響。

## 報告內容

每次掃描都會在 `reports/<編號>/` 產生 `report.html`、`findings.csv`、`summary.json`、`tool_versions.json` 和 `raw/`。`report.html` 有 5 個頁籤，單獨一個檔案就能開啟，但比較功能需要讀取同資料夾和舊報告的 `summary.json`。

頁籤依序是總覽、主機清單、工具比較、核心與漏洞明細、與上次比較。「核心與漏洞明細」可以查主機載入了哪些核心模組（`lsmod`），也可以依工具篩選漏洞。

- **排序**：已知遭利用（KEV）最前面，接著依 EPSS 分級、嚴重度、能不能修排列。幾套工具同時回報不影響順序。
- **建議處理清單**：預設列 12 項，KEV 超過 12 項時會全部列出。非 KEV 的項目由各主機輪流排入。
- **漏洞編號**：`UBUNTU-CVE-*` 和 `DEBIAN-CVE-*` 會統一成 `CVE-*`，方便對照有幾套工具回報（`3/3`、`2/3`、`1/3`）。
- **例外清單**：存在 `exceptions/ignore.json`，要填理由和到期日。報告會寫出例外的筆數，也可以切換顯示。

### 修補狀態

Ubuntu 系統套件（deb）能不能修，是用 Canonical 官方的 OSV 資料判斷的。

| 狀態 | 報告上的文字 | 意思 |
|---|---|---|
| `available` | 一般更新可修 | 一般更新（不需 Pro）就有修好的新版 |
| `pro` | 需 Ubuntu Pro | 修好的新版只提供給 Ubuntu Pro |
| `none` | 目前沒有修補 | Canonical 有列出這個套件受影響，但還沒有修好的版本 |
| `unknown` | 未確認 | 無法判斷，例如索引缺少或損壞、不知道系統版本、查不到紀錄。**不代表沒有修補** |
| `not_affected` | 官方判定已修補 | 目前安裝的版本已經等於或高於官方修好的版本 |

Canonical 的資料只涵蓋 Ubuntu。其他系統和非 deb 套件，以掃描工具的結果為準。

官方資料來自 `https://security-metadata.canonical.com/osv/osv-all.tar.xz`，下載約 `~74 MB`，建成的索引約 `~630 MB`，放在 `cache/ubuntu/status.sqlite`。更新時會先保留舊索引，等新的建好才換掉，所以要多留一些暫存空間。

索引會跟著網頁的「安裝／更新工具與 DB」、文字選單 `1 -> 1` 或 `auto update` 一起更新。只有索引更新失敗時會顯示警告，並繼續用舊的。掃描和產生報告只讀本機索引，不會連到 Canonical。

```bash
./scanpack.sh auto update            # 掃描工具、資料庫和 Canonical 索引
python3 ubuntu_status.py update      # 只更新 Canonical 索引
python3 ubuntu_status.py info        # 顯示索引狀態和資料日期
```

**從舊版升級後**，要先執行一次「安裝／更新工具與 DB」建立索引，再重新掃描。在那之前，Ubuntu 系統套件都會顯示「未確認」。v0.3.5 起需要 Trivy 0.63 以上，所以工具也要一起更新。

### 嚴重度

Ubuntu 的 deb 套件優先採用 Canonical 的評級，可能和 NVD 的 CVSS 分數不同。Canonical 標為 `untriaged` 或沒有紀錄時，才依序改用掃描工具的評級。其他套件（RPM、APK、PyPI、npm 等）固定依 `Grype > Trivy > OSV` 的順序採用。

每一筆的等級來源寫在報告明細，以及 `findings.csv` 最後一欄 `SeveritySource`。

### 已撤銷的 CVE

OSV 標為已撤銷的漏洞（`withdrawn`、`Rejected reason` 或 `** REJECT **`），如果沒有其他有效紀錄，也沒有其他工具回報，就不計入待處理數量和主機燈號。總覽會另外列出筆數，明細可以篩選「已撤銷 CVE（不計入待處理）」。這些項目在 `findings.csv` 的 `FixStatus` 是 `rejected`。

### 比較兩份報告

- v0.3.9 改了評級方式（`schema_version=3`）。和更早的報告（`schema_version < 3`）比較時，會顯示提醒並停止比較。
- 預設會找同模式的報告來比：線上比線上，離線比離線。手動選了不同模式的報告會看到提醒。

### Ubuntu Pro 啟用狀態

主機清單有「Ubuntu Pro」欄，總覽有台數摘要。標示「需 Ubuntu Pro」的項目，建議文字會依狀態改成啟用、直接更新、開啟 ESM 或續約。

- 採集時不執行 `pro`／`ua` 指令，也不在對方主機寫檔。`pro_probe.py` 在對方主機上先篩選過，只帶回用戶端版本、是否啟用、到期日、`esm-infra`／`esm-apps` 狀態和判斷依據，不會帶回帳號、合約或 token。
- 自訂的 `app_paths` 會整包帶回，內容要自己確認。工具會排除 Pro 用戶端的資料、憑證和 log（包括透過符號連結指到的），但還是不要填 `/etc`、`/var` 這種大範圍的路徑。
- 「未確認」不代表沒啟用。對方主機沒有 `python3`、資料不足，或採集資料是舊版時，都會顯示未確認。舊資料要重新採集才會有結果。
- 是否到期以採集日期判斷。一般帳號讀不到到期日時，只顯示「已啟用」。
- Rocky、Alpine 和容器映像檔顯示「不適用」。

## 限制與安全

- 工具只檢查，不會更新套件、卸載核心模組或重開主機。
- 剛公開的漏洞要等資料庫收錄才查得到。重要的檢查之前，請先更新資料庫。
- `bin/`、`cache/`、`reports/`、`work/`、`collected/`、`images/`、`inventory/hosts.json`，以及含有內部主機資料的 `exceptions/ignore.json`，都不要提交到 Git。

## 相關連結

- [Trivy](https://trivy.dev/)（[GitHub](https://github.com/aquasecurity/trivy)）
- [Syft](https://github.com/anchore/syft) 和 [Grype](https://github.com/anchore/grype)
- [OSV-Scanner](https://google.github.io/osv-scanner/)（[GitHub](https://github.com/google/osv-scanner)）
- Canonical 公告：[Ubuntu Certified Security Scanner Program](https://canonical.com/blog/canonical-launches-the-ubuntu-certified-security-scanner-program)。ucss-pack 由資褓儲存（DataSitter）整合製作，沒有經過 Canonical 認證或背書。逐項對照見[官方依據對照表](OFFICIAL_BASIS.md)。
