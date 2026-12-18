#!/usr/bin/env bash
# 每日備份：PostgreSQL 傾印 + apiserver 資料（含加密金鑰）+ 憑證與密碼 → restic（加密、去重複）。
# cron：30 2 * * * root /opt/sbom-platform/server/backup.sh >> /var/log/sbom-backup.log 2>&1
# 警告：restic 密碼另存一份到離線保管處；只放在服務器上，主站損毀時備份無法解密。
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
SBOM_ENV=${SBOM_ENV:-$HERE/../sbom.env}
source "$SBOM_ENV"
export RESTIC_REPOSITORY RESTIC_PASSWORD_FILE
DUMP_TIMEOUT_SEC=1800
STAGE=$(mktemp -d "$SBOM_ROOT/.backup.XXXX"); trap 'rm -rf "$STAGE"' EXIT
compose(){ docker compose -f "$HERE/compose.yaml" --env-file "$SBOM_ENV" "$@"; }

[ -d "$RESTIC_REPOSITORY" ] || { echo "ERR 備份位置未掛載：$RESTIC_REPOSITORY" >&2; exit 1; }
restic cat config >/dev/null 2>&1 || restic init

timeout "$DUMP_TIMEOUT_SEC" docker compose -f "$HERE/compose.yaml" --env-file "$SBOM_ENV" exec -T postgres pg_dump -U dtrack -d dtrack -Fc > "$STAGE/dtrack.dump"
[ -s "$STAGE/dtrack.dump" ] || { echo "ERR 資料庫傾印為空" >&2; exit 1; }

restic backup --tag sbom --host sbom "$STAGE/dtrack.dump" \
  "$SBOM_ROOT/apiserver" "$SBOM_ROOT/pki" "$SBOM_ROOT/secrets" "$SBOM_ENV"
restic forget --tag sbom --keep-daily "$BACKUP_KEEP_DAILY" --prune
restic check --read-data-subset=5%
echo "$(date -Is) 備份完成"
