#!/usr/bin/env bash
# 在「跳板機」由 cron 執行的一次完整週期：收集 → 上傳 → 清理舊結果。
# cron：0 */6 * * * sbomops /opt/sbom-platform/collect/run-cycle.sh /etc/sbom/hosts.txt >> /var/log/sbom-cycle.log 2>&1
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
LIST=${1:?用法：$0 hosts.txt}
PARALLEL=${PARALLEL:-3}
KEEP_DAYS=${KEEP_DAYS:-30}                 # 跳板機只留近期結果；長期保存在 SBOM 服務器
DEST=$HERE/out/$(date +%Y%m%d-%H%M); export DEST

"$HERE/collect-all.sh" "$LIST" "$PARALLEL" || true   # 部分主機失敗仍上傳成功的部分；失敗清單在 summary.txt
"$HERE/upload.sh" "$DEST"
find "$HERE/out" -mindepth 1 -maxdepth 1 -type d -mtime +"$KEEP_DAYS" -exec rm -rf {} +
fails=$(grep -c '^FAIL' "$DEST/summary.txt" || true)
[ "$fails" -eq 0 ] || { echo "WARN $fails 台收集失敗：$DEST/summary.txt" >&2; exit 2; }
