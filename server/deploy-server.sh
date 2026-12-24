#!/usr/bin/env bash
# 部署 SBOM 服務器（主站或備援站相同）。在內網服務器以 root 執行。可重複執行。
# 前置：已安裝 Docker + Compose v2；已複製 sbom.env；已用 feeds-load.sh 載入漏洞庫。
# 用法：./deploy-server.sh images-YYYYMMDD.tar   （同目錄需有 images-YYYYMMDD.lock 與兩個 .sha256）
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
export SBOM_ENV=${SBOM_ENV:-$HERE/../sbom.env}
READY_TIMEOUT_SEC=600              # DT 第一次啟動要建資料表，較慢
[ "$(id -u)" -eq 0 ] || { echo "ERR 需要 root" >&2; exit 1; }
[ -s "$SBOM_ENV" ] || { echo "ERR 找不到 $SBOM_ENV（從 sbom.env.example 複製）" >&2; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "ERR 需要 Docker Compose v2" >&2; exit 1; }
source "$SBOM_ENV"
compose(){ docker compose -f "$HERE/compose.yaml" --env-file "$SBOM_ENV" "$@"; }

# 1. 目錄與密碼（已存在就保留，避免換掉資料庫密碼）
install -d -m 700 "$SBOM_ROOT/secrets"
# postgres 要 755：容器以非 root 帳號進入；資料子目錄由映像自行設為 700
install -d -m 755 "$SBOM_ROOT/postgres" "$SBOM_ROOT/apiserver" "$SBOM_ROOT/trivy-cache"
chown 1000:1000 "$SBOM_ROOT/apiserver"          # apiserver 映像以 UID 1000 執行
for s in db_password trivy_token restic_password; do
  f=$SBOM_ROOT/secrets/$s
  [ -s "$f" ] || { (umask 077; openssl rand -hex 24 > "$f"); echo "已產生 $f"; }
done
chmod 644 "$SBOM_ROOT/secrets/db_password" "$SBOM_ROOT/secrets/trivy_token"  # compose secret 需容器可讀

# 2. 憑證
"$HERE/pki.sh" init

# 3. 映像（內網不能 pull，只從映像包載入）。每個映像的 ID 必須等於中繼主機用摘要值拉取時記錄的 ID。
"$HERE/../feeds/check-pins.sh"
TAR=${1:?用法：$0 images-YYYYMMDD.tar}; LOCK=${TAR%.tar}.lock
(cd "$(dirname "$TAR")" && sha256sum -c --quiet "$(basename "$TAR").sha256" "$(basename "$LOCK").sha256") \
  || { echo "ERR 映像包或 .lock 校驗碼不符" >&2; exit 1; }
docker load -q -i "$TAR"
"$HERE/verify-images.sh" "$LOCK"

# 4. 漏洞庫
[ -s "$SBOM_ROOT/trivy-cache/db/trivy.db" ] || { echo "ERR 尚未載入漏洞庫，先執行 feeds/feeds-load.sh" >&2; exit 1; }

# 5. 啟動並等待就緒
compose up -d --pull never
echo -n "等待 Dependency-Track 就緒"
deadline=$((SECONDS+READY_TIMEOUT_SEC))
until curl -fsS --max-time 5 http://127.0.0.1:9000/health/ready >/dev/null 2>&1; do
  [ $SECONDS -lt $deadline ] || { echo; echo "ERR ${READY_TIMEOUT_SEC}s 內未就緒，查看：docker compose logs apiserver" >&2; exit 1; }
  echo -n .; sleep 5
done
echo " OK"
cat <<EOF

部署完成：https://$SBOM_FQDN（預設帳號 admin / admin，第一次登入必須改密碼）
接著在網頁完成（只做一次，設定存在資料庫）：
  1. 管理 → 漏洞來源：關閉 NVD、GitHub Advisories、OSV 鏡像（內網無法下載）
  2. 管理 → Secrets：新增一筆，值 = $SBOM_ROOT/secrets/trivy_token 內容
     管理 → 分析器：啟用 Trivy，API URL = http://trivy:4954，API Token 選剛才的 Secret，
     並開啟「Scan OS」（預設關閉；不開就不會比對任何 OS 套件）
  3. 管理 → 存取管理 → 團隊：建立「sbom-uploader」，權限只給 BOM_UPLOAD、PROJECT_CREATION_UPLOAD，產生 API Key
  4. 簽發跳板機憑證：$HERE/pki.sh client jumphost01
EOF
