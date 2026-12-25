#!/usr/bin/env bash
# 在「SBOM 服務器」執行。用 Trivy 和 OSV-Scanner 兩套漏洞庫離線比對 SBOM，產出 findings.csv。
# 兩者結果不一致的項目（source 欄不是 both）要人工確認。
# 收集結果先從跳板機複製過來：scp -r jumphost:/opt/sbom-platform/collect/out/<日期> /srv/sbom/scans/
# 用法：./scan-offline.sh /srv/sbom/scans/20261030-0700
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
source "${SBOM_ENV:-$HERE/../sbom.env}"
DIR=$(cd "${1:?用法：$0 收集結果目錄}" && pwd)
CACHE=$SBOM_ROOT/trivy-cache
OSV_SCANNER=$SBOM_ROOT/tools/osv-scanner   # 從 tools-*.tgz 取出
SCAN_TIMEOUT=10m
OSV_TIMEOUT_SEC=600
[ -x "$OSV_SCANNER" ] || { echo "ERR 找不到 $OSV_SCANNER" >&2; exit 1; }

# 漏洞庫過期就停止：舊資料會讓人誤以為「沒有漏洞」
age=$(python3 - "$CACHE/db/metadata.json" <<'EOF'
import json, sys, datetime as dt
t = dt.datetime.fromisoformat(json.load(open(sys.argv[1]))["UpdatedAt"].replace("Z", "+00:00"))
print((dt.datetime.now(dt.timezone.utc) - t).days)
EOF
)
[ "$age" -le "$MAX_FEED_AGE_DAYS" ] || { echo "ERR 漏洞庫已 $age 天未更新（上限 $MAX_FEED_AGE_DAYS 天），先載入新情資包" >&2; exit 1; }

fails=0
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
while IFS= read -r -d '' f; do
  rel=${f#"$DIR"/}
  docker run --rm --network none -v "$CACHE:/cache:ro" -v "$DIR:/scan" "$TRIVY_IMAGE" \
    sbom "/scan/$rel" --cache-dir /cache --skip-db-update --offline-scan --timeout "$SCAN_TIMEOUT" \
    --quiet -f json -o "/scan/${rel%.cdx.json}.trivy.json" || { echo "WARN Trivy 比對失敗：$rel" >&2; fails=$((fails+1)); }
  # OSV 以原始碼套件名建檔，先轉換 deb / apk 的套件名
  log=${f%.cdx.json}.osv.log; rm -f "${f%.cdx.json}.osv.json"
  python3 "$HERE/osv_sbom.py" "$f" "$TMP/osv.cdx.json" || { echo "WARN SBOM 無法解析：$rel" >&2; fails=$((fails+1)); continue; }
  # osv-scanner：結束碼 0 = 無漏洞、1 = 有漏洞，其他 = 失敗。缺少某生態系的漏洞庫時它只警告並略過，這裡視為失敗。
  rc=0; OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=$SBOM_ROOT/osv-db timeout "$OSV_TIMEOUT_SEC" "$OSV_SCANNER" scan --offline \
    -L "$TMP/osv.cdx.json" --format json --output "${f%.cdx.json}.osv.json" >/dev/null 2>"$log" || rc=$?
  # 空 SBOM（例：scratch 映像）回傳 128，不是失敗
  if [ "$rc" -eq 128 ] && grep -q 'No package sources found' "$log"; then rc=0; fi
  # 工具看不懂的漏洞記錄會被略過，只警告：重跑無法解決，要升級 osv-scanner
  skipped=$(grep -c 'is not a valid JSON file' "$log" || true)
  [ "$skipped" -eq 0 ] || echo "WARN OSV 略過 $skipped 筆無法解析的漏洞記錄：$rel" >&2
  if [ "$rc" -gt 1 ] || grep -q 'could not load db' "$log"; then
    echo "WARN OSV 比對不完整：$rel（見 ${rel%.cdx.json}.osv.log）" >&2; fails=$((fails+1))
  fi
done < <(find "$DIR" -name '*.cdx.json' ! -name '*.installed.cdx.json' -print0)   # Windows 登錄檔清單沒有 purl，無法比對

python3 "$HERE/report.py" "$DIR" "$SBOM_ROOT/feeds/kev.json" > "$DIR/findings.csv"
echo "排查清單：$DIR/findings.csv（$(($(wc -l < "$DIR/findings.csv")-1)) 筆，漏洞庫 $age 天前）"
[ "$fails" -eq 0 ]
