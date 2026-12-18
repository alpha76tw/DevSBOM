#!/usr/bin/env bash
# 在「中繼主機」執行，第一次使用或升級版本時才用。查出每個映像標籤目前的摘要值。
# 輸出可直接貼進 sbom.env。貼上前，到官方發佈頁核對摘要值，並確認版本不在已知的受害範圍。
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
source "${SBOM_ENV:-$HERE/../sbom.env}"
for k in $IMAGE_KEYS; do
  img_var=${k}_IMAGE; img=${!img_var}
  docker pull -q "$img" >/dev/null
  digests=$(docker image inspect -f '{{range .RepoDigests}}{{println .}}{{end}}' "$img")
  digest=$(grep -m1 "^${img%:*}@" <<< "$digests" | cut -d@ -f2 || true)
  [ -n "$digest" ] || { echo "ERR 查不到 $img 的摘要值" >&2; exit 1; }
  echo "${k}_DIGEST=$digest   # $img"
done
