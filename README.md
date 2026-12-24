# SBOM 平台 v2.1（內網限定）

v2.1 依國家資通安全研究院〈SBOM 開源工具使用說明〉（2026-03-25）調整：Trivy 升到 0.69.3、syft 升到 1.42.3，全部映像與執行檔用雜湊值鎖定，加上 OSV-Scanner 交叉比對。

## 架構

| 區域 | 主機 | 軟體 | 腳本 |
|---|---|---|---|
| 外網側 | 中繼主機 | Docker、curl | `feeds/pin-images.sh`、`feeds/relay-build.sh` |
| 內網 | SBOM 服務器（主站） | Docker：Dependency-Track 5.1、PostgreSQL 18、Trivy server、nginx | `server/*`、`feeds/feeds-load.sh`、`report/*` |
| 內網 | SBOM 服務器（備援） | 同主站，平時不啟動 | `server/restore.sh` |
| 內網 | 跳板機 | OpenSSH、PowerShell、syft | `collect/*` |

- 收集：跳板機用 SSH / WinRM 拉取。目標主機不裝代理程式，收完就清除暫存檔。
- 上傳：跳板機經 8443 埠上傳。8443 只接受內部 CA 簽發的用戶端憑證，而且只開放 `/api/v1/bom`。
- 比對：Dependency-Track 用 Trivy 分析器比對，關閉內建的 NVD / GHSA / OSV 鏡像。Trivy 只讀本機漏洞庫。
- 情資：中繼主機每日產生情資包（Trivy 漏洞庫 + OSV 漏洞庫 + KEV），單向搬入內網。每個包都附 SHA256，Trivy 版本必須一致。
- 交叉比對：`scan-offline.sh` 同時跑 Trivy 和 OSV-Scanner。findings.csv 的 `source` 欄是 `trivy` 或 `osv` 時，表示只有一方找到，要人工確認。Ubuntu 核心與 GitHub Actions 不做 OSV 比對（工具限制，執行時會警告）。
- 供應鏈防護：映像用摘要值拉取，內網用映像 ID 驗證；syft、osv-scanner 對照官方 SHA256；`check-pins.sh` 拒絕 Trivy 0.69.4–0.69.6（CVE-2026-33634）。
- 備份：每日 `pg_dump` 加 apiserver 資料（含加密金鑰）、憑證、密碼，寫入 restic。RPO 24 小時。

## 首次部署順序

```bash
# 中繼主機
cp sbom.env.example sbom.env                 # 調整 SBOM_FQDN 等
feeds/pin-images.sh                          # 輸出 *_DIGEST=sha256:…；到官方發佈頁核對後貼進 sbom.env
feeds/relay-build.sh --images --tools        # → bundle/vulnfeeds-*.tgz、images-*.tar/.lock、tools-*.tgz（各附 .sha256）

# SBOM 服務器（root）：搬入 bundle/ 與整個 sbom-platform/
cp sbom.env.example sbom.env                 # 內容與中繼主機相同
feeds/feeds-load.sh bundle/vulnfeeds-*.tgz
(cd bundle && sha256sum -c tools-*.tgz.sha256) && tar -xzf bundle/tools-*.tgz -C /srv/sbom   # → /srv/sbom/tools/osv-scanner
server/deploy-server.sh bundle/images-*.tar  # 驗證映像 ID；結尾會列出 4 個網頁設定步驟
server/pki.sh client jumphost01

# 跳板機
install -d -m 700 /etc/sbom                  # 放 ca.crt、client.crt、client.key、api_key、hosts.txt
tar -xzf tools-*.tgz --strip-components=1 -C collect tools/syft   # 先在服務器驗過 .sha256
collect/run-cycle.sh /etc/sbom/hosts.txt     # 先手動跑一次，確認後再加 cron
```

## 排程

| 主機 | 時間 | 指令 |
|---|---|---|
| 跳板機 | 每 6 小時 | `collect/run-cycle.sh /etc/sbom/hosts.txt` |
| 中繼主機 | 每日 | `feeds/relay-build.sh` → 搬運 → 服務器執行 `feeds/feeds-load.sh` |
| SBOM 服務器 | 每日 02:30 | `server/backup.sh` |
| 備援站 | 每季 | DR 演練：`server/restore.sh` |

## 升級工具版本

1. 改 `sbom.env` 的版本號，把對應的 `*_DIGEST` 改回 `PIN_ME`、`*_SHA256` 改成官方 checksums 檔的新值。
2. 中繼主機：`feeds/pin-images.sh` → 核對 → 貼回；`feeds/relay-build.sh --images --tools`。
3. 內網：同一份 `sbom.env`，依「首次部署順序」載入。Trivy 版本變了，情資包也要用新版重新產生。

## 首次盤點時的自我檢查（CVE-2026-33634）

Trivy 0.69.4–0.69.6 由攻擊者發佈，執行過的環境要把它能接觸的機密全部更換。第一次收集完成後，找出裝過這些版本的主機：

```bash
grep -rlE 'aquasecurity/trivy@v?0\.69\.[4-6]\b|/trivy@0\.69\.[4-6]' /srv/sbom/scans --include='*.cdx.json'
```

CI/CD 用過 `aquasecurity/trivy-action` 或 `setup-trivy` 的，另外查 workflow 執行紀錄；SBOM 只看得到主機上的檔案。

## 測試

```bash
cd report && python3 -m unittest report_test.py
shellcheck -S warning -e SC1090 */*.sh
docker compose -f server/compose.yaml --env-file sbom.env config -q
```
