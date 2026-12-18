#!/usr/bin/env bash
# 檢查 sbom.env：每個映像都有摘要值，而且 Trivy 不是已知的惡意版本。中繼主機與服務器都會呼叫。
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
source "${SBOM_ENV:-$HERE/../sbom.env}"
# CVE-2026-33634 / GHSA-69fq-xp46-6x23：這些版本是攻擊者用竊取的憑證發佈的
COMPROMISED_TRIVY_VERSIONS="0.69.4 0.69.5 0.69.6"

bad=0
for v in $COMPROMISED_TRIVY_VERSIONS; do
  [[ $TRIVY_VERSION == "$v" || $TRIVY_IMAGE == *":$v" ]] && { echo "ERR Trivy $v 是惡意版本（CVE-2026-33634），改用 0.69.3 或官方確認安全的新版" >&2; bad=1; }
done
[[ $TRIVY_IMAGE == *":$TRIVY_VERSION" ]] || { echo "ERR TRIVY_IMAGE 與 TRIVY_VERSION 不一致" >&2; bad=1; }
for k in $IMAGE_KEYS; do
  d=${k}_DIGEST
  [[ ${!d:-} =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "ERR ${k}_DIGEST 未鎖定（執行 feeds/pin-images.sh）" >&2; bad=1; }
done
exit "$bad"
