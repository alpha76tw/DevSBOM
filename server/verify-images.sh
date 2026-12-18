#!/usr/bin/env bash
# 對照 images-*.lock，確認 sbom.env 的每個映像都已載入，而且映像 ID 和中繼主機記錄的一致。
# 用法：./verify-images.sh images-YYYYMMDD.lock
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
source "${SBOM_ENV:-$HERE/../sbom.env}"
LOCK=${1:?用法：$0 images-YYYYMMDD.lock}
bad=0
for k in $IMAGE_KEYS; do
  v=${k}_IMAGE; tag=${!v}
  want=$(awk -v t="$tag" '$1==t{print $2}' "$LOCK")
  have=$(docker image inspect -f '{{.Id}}' "$tag" 2>/dev/null || true)
  if [ -z "$want" ]; then echo "ERR $LOCK 沒有 $tag" >&2; bad=1
  elif [ "$want" != "$have" ]; then echo "ERR $tag 映像 ID 不符（lock=$want 本機=${have:-未載入}）" >&2; bad=1
  else echo "OK  $tag"; fi
done
exit "$bad"
