# 官方依據對照表

ucss-pack 依據 Canonical 在 2026 年 12 月 9 日公布的 [Ubuntu Certified Security Scanner Program](https://canonical.com/blog/canonical-launches-the-ubuntu-certified-security-scanner-program) 設計。這份文件逐項列出公告的內容、工具怎麼做，以及還沒做到的部分。

> **通過認證的是個別掃描工具，不是 ucss-pack。** 認證由 Canonical 親自執行評測後授予。ucss-pack 由資褓儲存（DataSitter）整合製作，沒有經過 Canonical 認證或背書，也沒有參加評測。

整理日期：2026-12-29。適用版本：v0.3.9。

## 用了哪些掃描工具

公告把認證分成兩類：軟體組成分析（SCA，盤點裝了哪些套件）和漏洞掃描。首批名單中，ucss-pack 用了四套：

| 工具 | 公告的認證類別 | 在 ucss-pack 的用途 |
|---|---|---|
| Anchore Syft | SCA | 盤點套件，產生 SBOM（軟體清單）給 Grype 和 OSV-Scanner 使用 |
| Anchore Grype | 漏洞掃描 | 找漏洞，並提供「已知遭利用」和遭利用機率 |
| Google OSV-Scanner | 漏洞掃描 | 找漏洞 |
| Aqua Security Trivy | SCA | **找漏洞** |

兩點要注意：

- Trivy 列在 SCA 類，ucss-pack 用的卻是它的漏洞掃描功能，這項用途不在公告的認證類別內。
- 公告沒有寫通過認證的版本。ucss-pack 更新時會下載各工具的最新版，實際版本寫在每份報告裡。

首批名單中的 Google OSV-SCALIBR 和 NetRise Turbine，ucss-pack 沒有直接使用。

## 公告的檢查重點

| 公告看什麼 | ucss-pack 怎麼做 | 狀態 |
|---|---|---|
| 漏洞要對到正確的套件 | Ubuntu 的 deb 套件用系統版本、來源套件名稱和 CVE 編號，查詢 Canonical 的資料 | 已實作 |
| 分得出來源套件和二進位套件 | 用來源套件名稱查詢，報告同時列出實際安裝的套件 | 已實作 |
| Ubuntu 已修好的漏洞不要再報 | 安裝版本已達官方修補版本時，改列「官方判定已修補」，不計入待處理 | 已實作 |
| 修補版本要正確，包含 Ubuntu Pro 的 ESM 修補 | 依 Canonical 的資料寫出修補版本，並分成「一般更新可修」和「需 Ubuntu Pro」 | 已實作 |
| 套件的授權（license）資訊要正確 | 報告不列授權資訊 | 不在範圍內 |

判定規則的細節在[技術參考](REFERENCE.md)。

## 用了哪些官方資料

| 公告列出的資料 | ucss-pack |
|---|---|
| OSV | 有用，來源是 `https://security-metadata.canonical.com/osv/osv-all.tar.xz` |
| USN（安全公告） | 沒有直接匯入 |
| LSN（Livepatch 公告） | 沒有用。報告會列出 Livepatch 狀態，但不判斷哪些核心漏洞已由 Livepatch 修補 |
| OpenVEX | 沒有直接匯入 Canonical 的檔案 |
| OVAL | 沒有用 |

## 涵蓋範圍

| 項目 | 公告的範圍 | ucss-pack |
|---|---|---|
| Ubuntu LTS | 14.04～26.04 | 只在 20.04 和 24.04 主機做過完整的實機測試，其他版本尚未驗證 |
| Ubuntu Core | 16～26 | 尚未驗證 |
| 檢查對象 | deb 套件和 Ubuntu 映像檔 | 主機套件和容器映像檔（`.tar`） |

Rocky、Alpine 和 PyPI、npm 等套件不在公告範圍內，修補狀態以掃描工具的結果為準。

## 對外怎麼說

可以這樣說：

> ucss-pack 依據 Canonical 的 Ubuntu Certified Security Scanner Program 公告設計，整合公告列出的掃描工具，並用 Canonical 公開的資料判斷 Ubuntu 套件的修補狀態。

這些說法不正確，請不要使用：

- 「ucss-pack 通過 Canonical 認證」或「Ubuntu Certified」
- 「Canonical 官方工具」或「Canonical 推薦」
- 「掃描結果經過 Canonical 認證」。結果經過 ucss-pack 合併和重新排序，不等於任何一套認證工具的原始結果。

Ubuntu 和 Canonical 是 Canonical Ltd. 的註冊商標。
