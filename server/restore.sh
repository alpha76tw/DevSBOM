#!/usr/bin/env bash
# 在「備援站」還原最新備份並啟動。用於 DR 演練或主站損毀。
# 前置：備援站已執行過 deploy-server.sh 的前置（Docker、映像、漏洞庫），並掛載備份位置。
# 用法：./restore.sh [restic 快照 ID，預設 latest]
# RPO = 備份間隔（每日一次 → 最多遺失 24 小時；遺失的清冊下次收集時補回）。
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
SBOM_ENV=${SBOM_ENV:-$HERE/../sbom.env}
source "$SBOM_ENV"
export RESTIC_REPOSITORY RESTIC_PASSWORD_FILE
SNAP=${1:-latest}
READY_TIMEOUT_SEC=600
compose(){ docker compose -f "$HERE/compose.yaml" --env-file "$SBOM_ENV" "$@"; }

[ -s "$RESTIC_PASSWORD_FILE" ] || { echo "ERR 找不到 restic 密碼檔 $RESTIC_PASSWORD_FILE（從離線保管處取回）" >&2; exit 1; }
if grep -q . <<< "$(compose ps --status running -q apiserver)"; then
  echo "ERR 本機 apiserver 正在執行。還原會覆蓋資料，先執行：docker compose -f $HERE/compose.yaml down" >&2; exit 1
fi

R=$(mktemp -d); trap 'rm -rf "$R"' EXIT
restic restore "$SNAP" --tag sbom --target "$R"
dump=$(find "$R" -name dtrack.dump -print -quit); [ -s "$dump" ] || { echo "ERR 快照中沒有資料庫傾印" >&2; exit 1; }

# 檔案：apiserver（加密金鑰）、憑證、密碼必須和資料庫同一份備份
for d in apiserver pki secrets; do
  src=$(find "$R" -type d -path "*${SBOM_ROOT}/$d" -print -quit)
  [ -n "$src" ] || { echo "ERR 快照中沒有 $d" >&2; exit 1; }
  rm -rf "${SBOM_ROOT:?}/$d"; cp -a "$src" "$SBOM_ROOT/$d"
done

compose up -d postgres
until compose exec -T postgres pg_isready -U dtrack -d dtrack >/dev/null 2>&1; do sleep 2; done
# 本機資料庫若以前建立過，密碼和備份不同，改成備份的密碼（密碼走 stdin，不出現在 ps）
printf "ALTER USER dtrack PASSWORD '%s';\n" "$(cat "$SBOM_ROOT/secrets/db_password")" \
  | compose exec -T postgres psql -q -v ON_ERROR_STOP=1 -U dtrack -d dtrack
compose exec -T postgres pg_restore -U dtrack -d dtrack --clean --if-exists --no-owner < "$dump"
compose up -d --wait --wait-timeout "$READY_TIMEOUT_SEC" \
  || { echo "ERR 服務未就緒，查看：docker compose logs apiserver" >&2; exit 1; }
echo "還原完成。把內網 DNS 的 $SBOM_FQDN 指到本機，跳板機就會改送到這裡。"
