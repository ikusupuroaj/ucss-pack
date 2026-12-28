# ucss-pack

幫你檢查 Linux 主機有哪些已知漏洞，並告訴你**先修哪個、怎麼修**。不用懂 Linux 也能操作。

![檢查報告畫面](web/assets/step-report-overview.png)

- **只讀不改**：不會在被檢查的主機安裝軟體，也不會修改設定。
- **一次用三套工具比對**：Trivy、Syft + Grype、OSV-Scanner。
- **看得懂的結果**：分成「一般更新可修」「需 Ubuntu Pro」「目前沒有修補」「未確認」「官方判定已修補」，並依優先順序排好。
- **支援的主機**：Ubuntu、Debian、Rocky 等 RHEL 系列、Alpine，以及容器打包檔（`.tar`）。

> 本工具為社群整合腳本，**非 Canonical 官方認證或背書產品**。目前版本：v0.3.9。

## 先認識 3 種電腦

| 名稱 | 是什麼 |
|---|---|
| **你的電腦** | 你現在用的 Windows 或 Mac，用來看網頁和報告 |
| **掃描機** | 安裝 ucss-pack 的 Linux 電腦，檢查工作都在這裡跑 |
| **被掃描主機** | 要檢查的伺服器，不用安裝任何東西 |

另外會看到幾個名詞：**終端機**是用打字操作電腦的視窗；**SSH** 是從你的電腦安全連到另一台電腦的方法；**SSH 金鑰**是代替密碼的一對檔案，私鑰自己留著，公鑰交給對方主機；**跳板機**是中間轉接的主機，公司有規定時才會用到。

## 開始之前

請準備好這些資料，不知道的可以問 IT：

- 掃描機的 **IP、帳號、密碼**
- 掃描機是 Ubuntu 或其他 Linux，處理器是 **Intel／AMD（x86_64）**，可用空間約 **8 GB**，而且能上網
- 要檢查的主機的 **IP 和登入帳號**

打開你電腦的終端機：Windows 按開始後輸入 `PowerShell`；Mac 按 `Cmd`+`空白鍵` 後輸入「終端機」。

> 指令裡的中文（例如 `帳號`、`掃描機IP`）要換成你自己的資料。輸入密碼時畫面不會出現任何字，這是正常的，打完按 Enter。

## 第一次安裝（只做一次）

**1. 從你的電腦連到掃描機。** 如果問 `Are you sure you want to continue connecting`，確認 IP 沒錯後輸入 `yes`。

```bash
ssh 帳號@掃描機IP
```

**2. 安裝需要的小工具**（以 Ubuntu 為例，會要求輸入密碼）。

```bash
sudo apt update && sudo apt install -y git curl python3 openssh-client whiptail
```

**3. 下載 ucss-pack。**

```bash
cd ~ && git clone https://github.com/ikusupuroaj/ucss-pack.git && cd ucss-pack
```

**4. 安裝掃描工具和漏洞資料庫。** 要下載好幾 GB，請耐心等。最後看到「失敗項目（0）」就完成了；不是 0 就重跑同一行。

```bash
./scanpack.sh auto update
```

**5. 產生金鑰，之後用它代替密碼登入主機。** 連續按 Enter 使用預設值，密碼也留空。如果問 `Overwrite (y/n)?`，代表已經有金鑰，請輸入 `n`，直接做下一步。

```bash
ssh-keygen -t ed25519
```

**6. 把公鑰交給要檢查的主機。** 每台做一次，會問那台主機的密碼。

```bash
ssh-copy-id 主機帳號@主機IP
```

公司不能用密碼登入主機時，改用 `cat ~/.ssh/id_ed25519.pub` 顯示公鑰，把那一行交給 IT 加到授權名單。結尾沒有 `.pub` 的檔案是私鑰，不能給任何人。

**7. 離開掃描機。**

```bash
exit
```

## 用網頁操作（建議新手）

**1. 在你的電腦執行這行，連到掃描機：**

```bash
ssh -L 18473:127.0.0.1:18473 帳號@掃描機IP
```

**2. 在同一個視窗啟動網頁服務，視窗要一直開著：**

```bash
cd ~/ucss-pack && ./scanpack.sh web
```

**3. 打開瀏覽器，輸入 <http://127.0.0.1:18473/>。**

![網頁主控台](web/assets/step-dashboard.png)

接著在網頁上做 4 件事：

1. **被掃描機器** → 按「＋ 新增主機」，填入 IP 和帳號。
2. 勾選主機 → 按「測試 SSH 連線」，每台都要顯示 `PASS`。
3. 按「執行唯讀採集」，並勾著「採集後自動掃描」。
4. 完成後到「歷史報告」打開報告。

第 2 步如果失敗，通常是金鑰還沒交給那台主機，請另開一個終端機視窗連到掃描機，重做「第一次安裝」的第 6 步。每一步的圖文說明，請按網頁右上角的「**使用教學**」。用完在終端機按 `Ctrl`+`C` 停止服務。

## 用指令操作

先完成「第一次安裝」，再從你的電腦連到掃描機：

```bash
ssh 帳號@掃描機IP
```

連上後進入資料夾：

```bash
cd ~/ucss-pack
```

接著由上往下執行：

| 要做的事 | 指令 |
|---|---|
| 更新 ucss-pack | `./scanpack.sh auto self-update` |
| 更新漏洞資料（每次檢查前先做） | `./scanpack.sh auto update` |
| 登記主機（每台做一次） | `./scanpack.sh auto hosts add --alias web-prod-01 --host 主機IP --user 主機帳號` |
| 測試連線 | `./scanpack.sh auto hosts test` |
| **檢查所有主機並產生報告** | `./scanpack.sh auto collect --allow-partial --scan` |
| 只檢查掃描機自己 | `./scanpack.sh auto scan local` |
| 開藍白選單，不用記指令 | `./scanpack.sh` |
| 查看所有指令 | `./scanpack.sh auto --help` |

檢查完會顯示 `REPORT_DIR=…/reports/20261228-101500`，最後那串數字是報告編號。在**你的電腦**開一個新的終端機視窗，把報告抓回來：

```bash
scp "帳號@掃描機IP:ucss-pack/reports/報告編號/*.*" .
```

檔案會存在終端機目前的資料夾（通常是你的個人資料夾）。`report.html` 點兩下就能看，`findings.csv` 是完整清單。

每週自動檢查、離線掃描、比較前後差異，請看網頁「使用教學」的步驟 13～19。

## 報告怎麼看

先看這 3 個數字：

1. **已知遭利用**：已經有駭客在用的漏洞，第一優先。
2. **高危且可修補**：很嚴重，而且現在就能修。
3. **需 Ubuntu Pro**：修補已經做好，但要啟用 Ubuntu Pro 才能安裝。

| 修補狀態 | 你要做什麼 |
|---|---|
| 一般更新可修 | 安排更新套件 |
| 需 Ubuntu Pro | 請管理那台主機的 IT 啟用 Ubuntu Pro 後更新；已啟用就直接更新 |
| 目前沒有修補 | 評估隔離或限制存取，並持續追蹤 |
| 未確認 | **不代表安全**。先更新漏洞資料，仍未確認就人工查證 |
| 官方判定已修補 | 不用處理 |

總數上萬筆是正常的，多數是目前沒有修補的項目。主機顯示「**掃描不完整**」時，不可當成正常，請照畫面上的原因處理後重新掃描。

## 常見問題

| 狀況 | 處理方式 |
|---|---|
| 網頁打不開 | 確認終端機視窗還開著，而且有看到「已啟動」 |
| 網頁要求登入碼 | 登入碼在啟動畫面的 `ACCESS_TOKEN=` 後面；照上面方式啟動不需要登入 |
| SSH 權限拒絕 | 金鑰還沒交給主機，或帳號打錯，請重做「第一次安裝」的第 6 步 |
| SSH 連線逾時 | 檢查 IP、是否開機、防火牆，或是否要經過跳板機 |
| `No such file or directory` | 先輸入 `cd ~/ucss-pack` |
| 掃描不完整 | 先執行 `./scanpack.sh auto update`，再重新掃描 |
| 從舊版升級後很多「未確認」 | 執行 `./scanpack.sh auto update`，再重新掃描 |

## 安全與限制

- 只檢查和提出建議，**不會自動更新、重開機或修改主機**。
- 比對的是套件版本，不檢查弱密碼、設定錯誤或網站漏洞，不能取代滲透測試。
- 線上掃描時，OSV-Scanner 會把套件清單送到 `api.osv.dev` 查詢；不能外送資料的環境請用離線掃描。
- 報告含主機 IP 和弱點明細，只傳給需要的人，也不要上傳到公開的地方。

## 更多資料

- [技術參考 docs/REFERENCE.md](docs/REFERENCE.md)：完整選項、離線模式、修補狀態判定、嚴重度來源、排程範例
- [Trivy](https://trivy.dev/)、[Syft](https://github.com/anchore/syft)、[Grype](https://github.com/anchore/grype)、[OSV-Scanner](https://google.github.io/osv-scanner/)

## License

MIT
