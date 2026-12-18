#!/usr/bin/env bash
# 在「跳板機」執行。把收集結果經 mTLS 上傳到 Dependency-Track（8443 埠只收 SBOM）。
# 每個 *.cdx.json 成為一個專案：名稱 = 檔名主幹（例：web01.host、erp01.img-nginx_1.25）。
# 用法：./upload.sh out/20261030-0700
# 需要：/etc/sbom/{ca.crt,client.crt,client.key,api_key}（權限 600，api_key 是 sbom-uploader 團隊金鑰）
set -euo pipefail
DIR=${1:?用法：$0 收集結果目錄}
HERE=$(cd "$(dirname "$0")" && pwd)
source "${SBOM_ENV:-$HERE/../sbom.env}"
CRED=${CRED:-/etc/sbom}
UPLOAD_TIMEOUT_SEC=300
for f in ca.crt client.crt client.key api_key; do [ -s "$CRED/$f" ] || { echo "ERR 缺少 $CRED/$f" >&2; exit 1; }; done

ok=0; bad=0
while IFS= read -r -d '' f; do
  name=$(basename "$f" .cdx.json)
  # 金鑰從檔案讀進標頭（-H @file），不出現在 ps 指令列
  if curl -fsS -o /dev/null --max-time "$UPLOAD_TIMEOUT_SEC" \
       --cacert "$CRED/ca.crt" --cert "$CRED/client.crt" --key "$CRED/client.key" \
       -H @<(printf 'X-Api-Key: %s\n' "$(cat "$CRED/api_key")") \
       -F "projectName=$name" -F "projectVersion=current" -F "autoCreate=true" -F "bom=@$f" \
       "https://$SBOM_FQDN:$UPLOAD_PORT/api/v1/bom"; then ok=$((ok+1)); else bad=$((bad+1)); echo "FAIL $f" >&2; fi
done < <(find "$DIR" -name '*.cdx.json' -print0)
echo "上傳：$ok 成功 / $bad 失敗"
[ "$bad" -eq 0 ]
