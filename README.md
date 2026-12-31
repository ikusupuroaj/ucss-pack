# ucss-pack

> **設計依據：** 本工具依據 Canonical 在 2026 年 12 月 9 日公布的 [Ubuntu Certified Security Scanner Program](https://canonical.com/blog/canonical-launches-the-ubuntu-certified-security-scanner-program) 設計。它整合公告列出的 Syft、Trivy、Grype 和 OSV-Scanner，再用 Canonical 公開的資料，判斷 Ubuntu 套件能不能修、需不需要 Ubuntu Pro。逐項對照見[官方依據對照表](docs/OFFICIAL_BASIS.md)。
>
> 通過認證的是個別工具（Trivy 的認證類別是套件盤點）。**ucss-pack 本身沒有經過 Canonical 認證或背書。**

檢查 Linux 主機有哪些已知漏洞，並排出**該先修哪幾個、怎麼修**。沒用過 Linux 也可以照著下面的步驟做。

![檢查報告畫面](web/assets/step-report-overview.png)

工具用 SSH 讀取主機的套件清單，再交給 Trivy、Syft + Grype 和 OSV-Scanner 三套工具比對。它不會在被檢查的主機安裝軟體，也不會改設定。

可以檢查 Ubuntu、Debian、Rocky 等 RHEL 系列、Alpine，以及容器打包檔（`.tar`）。報告會寫每個漏洞能不能修、需不需要 Ubuntu Pro，並排好處理順序。

目前版本：v0.3.9。由資褓儲存（DataSitter）整合製作，不是 Canonical 的產品。

## 會用到的三種電腦

| 名稱 | 是什麼 |
|---|---|
| **你的電腦** | 你現在用的 Windows 或 Mac，用來看網頁和報告 |
| **掃描機** | 裝了 ucss-pack 的 Linux 電腦，檢查都在這裡跑 |
| **被掃描主機** | 要檢查的伺服器，不用安裝任何東西 |

下面還會看到這幾個名詞：

- **終端機**：用打字操作電腦的視窗。
- **SSH**：從你的電腦安全連到另一台電腦的方法。
- **SSH 金鑰**：用來代替密碼的兩個檔案。私鑰自己留著，公鑰放到對方主機上。
- **跳板機**：中間轉接的主機，公司有規定才會用到。

## 開始之前

先備妥這些資料，不知道的可以問 IT：

- 掃描機的 **IP、帳號、密碼**
- 掃描機是 Ubuntu 或其他 Linux，處理器是 **Intel／AMD（x86_64）**，可用空間 **20 GB** 以上，而且能上網
- 要檢查的主機的 **IP 和登入帳號**

打開你電腦的終端機：Windows 按開始後輸入 `PowerShell`；Mac 按 `Cmd`+`空白鍵` 後輸入「終端機」。

> 指令裡的中文（例如 `帳號`、`掃描機IP`）要換成你自己的資料。輸入密碼時畫面不會有任何反應，照樣打完按 Enter 就好。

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

**4. 安裝掃描工具和漏洞資料庫。** 要下載好幾 GB，會等一段時間。最後看到「失敗項目（0）」就裝好了。如果有失敗的項目，同一行再跑一次。

```bash
./scanpack.sh auto update
```

**5. 產生金鑰，之後用它代替密碼登入主機。** 一路按 Enter 用預設值就好，密碼（passphrase）也不要設。只有問你 `Overwrite (y/n)?` 時要輸入 `n`，這代表金鑰早就有了，直接做下一步。

```bash
ssh-keygen -t ed25519
```

**6. 把公鑰交給要檢查的主機。** 每台做一次，會問那台主機的密碼。

```bash
ssh-copy-id 主機帳號@主機IP
```

如果公司不能用密碼登入主機，改用 `cat ~/.ssh/id_ed25519.pub` 顯示公鑰，把那一行傳給 IT，請他們加到授權名單。結尾沒有 `.pub` 的檔案是私鑰，不能給任何人。

每台都確認一次，沒問密碼就直接顯示主機名稱，才算成功：

```bash
ssh 主機帳號@主機IP hostname
```

還是問密碼的話，再做一次 `ssh-copy-id`。

**7. 離開掃描機。**

```bash
exit
```

## 用網頁操作（第一次用，建議選這個）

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

接著在網頁上操作：

1. **被掃描機器** → 按「＋ 新增主機」，填入 IP 和帳號。
2. 勾選主機 → 按「測試 SSH 連線」，每台都要顯示 `PASS`。
3. 按「執行唯讀採集」，並勾著「採集後自動掃描」。
4. 完成後到「歷史報告」打開報告。

測試連線失敗的話，通常是公鑰還沒放到那台主機上。另開一個終端機視窗連到掃描機，重做「第一次安裝」的第 6 步。

想看每一步的圖文說明，按網頁右上角的「**使用教學**」。用完回到終端機按 `Ctrl`+`C` 停止服務。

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

檔案會存在終端機目前的資料夾，通常就是你的個人資料夾。`report.html` 點兩下就能看，`findings.csv` 是完整清單。

想設定每週自動檢查、離線掃描，或比較兩次結果，請看網頁「使用教學」的步驟 13～19。

## 報告怎麼看

先看這三個數字：

1. **已知遭利用**：已經有駭客在用的漏洞，最先修。
2. **高危且可修補**：很嚴重，而且現在就能修。
3. **需 Ubuntu Pro**：修補已經做好，但要啟用 Ubuntu Pro 才能安裝。

| 修補狀態 | 你要做什麼 |
|---|---|
| 一般更新可修 | 安排更新套件 |
| 需 Ubuntu Pro | 請管理那台主機的 IT 啟用 Ubuntu Pro 後更新；已啟用就直接更新 |
| 目前沒有修補 | 先評估能不能隔離或限制存取，之後再回來看有沒有修補 |
| 未確認 | **不代表安全**。先更新漏洞資料再掃一次，還是未確認就人工查證 |
| 官方判定已修補 | 不用處理 |

總數上萬筆是正常的，其中多數目前沒有修補。

看到主機顯示「**掃描不完整**」，不能當成沒問題。先照畫面上寫的原因處理，再重新掃描。

## 修補「需 Ubuntu Pro」的主機

工具只負責檢查，更新要自己動手。先備份，約好可以重開機的時間，並準備好 Ubuntu Pro 訂閱。

**1. 從掃描機登入要修補的主機：**

```bash
ssh 主機帳號@主機IP
```

**2. 啟用 Ubuntu Pro。** 畫面會出現網址和代碼，用瀏覽器打開網址，登入有訂閱的帳號，再輸入代碼：

```bash
sudo pro attach
```

**3. 更新套件：**

```bash
sudo apt update && sudo apt upgrade -y
```

**4. 重開機。** 有更新核心時一定要做，連線會中斷：

```bash
sudo reboot
```

主機開好後，重新採集並掃描，再到報告的「與上次比較」看差別。

## 常見問題

| 狀況 | 處理方式 |
|---|---|
| 網頁打不開 | 看一下終端機視窗是不是還開著，有沒有出現「已啟動」 |
| 網頁要求登入碼 | 照上面的方式啟動不用登入。用其他方式啟動時，登入碼在啟動畫面的 `ACCESS_TOKEN=` 後面 |
| SSH 權限拒絕 | 公鑰還沒放到主機上，或帳號打錯。重做「第一次安裝」的第 6 步 |
| SSH 連線逾時 | 檢查 IP、是否開機、防火牆，或是否要經過跳板機 |
| `No such file or directory` | 先輸入 `cd ~/ucss-pack` |
| 掃描不完整 | 先執行 `./scanpack.sh auto update`，再重新掃描 |
| 從舊版升級後很多「未確認」 | 執行 `./scanpack.sh auto update`，再重新掃描 |

## 安全與限制

- 工具只負責檢查和建議，**不會自動更新、重開機或修改主機**。
- 只比對套件版本，查不到弱密碼、設定錯誤或網站漏洞，所以不能取代滲透測試。
- 線上掃描時，OSV-Scanner 會把套件清單送到 `api.osv.dev` 查詢。資料不能外送的環境，請用離線掃描。
- 報告裡有主機 IP 和弱點明細，只傳給需要的人，不要放到公開的地方。

## 更多資料

- [官方依據對照表 docs/OFFICIAL_BASIS.md](docs/OFFICIAL_BASIS.md)：和 Canonical 公告逐項對照，以及還沒做到的部分
- [技術參考 docs/REFERENCE.md](docs/REFERENCE.md)：完整選項、離線模式、修補狀態判定、嚴重度來源、排程範例
- [Trivy](https://trivy.dev/)、[Syft](https://github.com/anchore/syft)、[Grype](https://github.com/anchore/grype)、[OSV-Scanner](https://google.github.io/osv-scanner/)

## License

MIT
