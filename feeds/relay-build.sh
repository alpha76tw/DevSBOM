#!/usr/bin/env bash
# 在「中繼主機」（可上網、不連內網）執行。產生要搬進內網的檔案包，每個都附 SHA256。
#   ./relay-build.sh            每日：情資包 vulnfeeds-YYYYMMDD.tgz（Trivy 漏洞庫 + OSV 漏洞庫 + CISA KEV）
#   ./relay-build.sh --images   首次與升級時：再加映像包 images-YYYYMMDD.tar + .lock
#   ./relay-build.sh --tools    首次與升級時：再加執行檔包 tools-YYYYMMDD.tgz（syft、osv-scanner）
# 需要：Docker、curl、與內網相同的 sbom.env
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
source "${SBOM_ENV:-$HERE/../sbom.env}"
OUT=${OUT:-$HERE/bundle}; D=$(date +%Y%m%d)
KEV_URL=https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
OSV_DB_URL=https://osv-vulnerabilities.storage.googleapis.com
HTTP_TIMEOUT_SEC=300
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
mkdir -p "$OUT"
seal(){ (cd "$OUT" && sha256sum "$1" > "$1.sha256"); echo "完成：$OUT/$1（$(du -h "$OUT/$1" | cut -f1)）"; }
get(){ curl -fsSL --retry 3 --max-time "$HTTP_TIMEOUT_SEC" -o "$2" "$1"; }

# 0. 拒絕已知的惡意版本與未鎖定的映像
"$HERE/check-pins.sh"
pinned(){ local i=${1}_IMAGE d=${1}_DIGEST; echo "${!i%:*}@${!d}"; }
TRIVY_PINNED=$(pinned TRIVY)

# 1. Trivy 漏洞庫。用和內網同一個映像下載，確保格式相容。
docker pull -q "$TRIVY_PINNED" >/dev/null
docker run --rm -v "$W/trivy-cache:/cache" "$TRIVY_PINNED" image --download-db-only --cache-dir /cache --quiet
[ -s "$W/trivy-cache/db/trivy.db" ] || { echo "ERR Trivy 漏洞庫下載失敗" >&2; exit 1; }

# 2. OSV 漏洞庫（交叉比對用）。路徑格式是 osv-scanner 的離線快取格式：<目錄>/osv-scanner/<生態系>/all.zip
IFS=, read -r -a ecos <<< "$OSV_ECOSYSTEMS"
for e in "${ecos[@]}"; do
  mkdir -p "$W/osv-db/osv-scanner/$e"
  get "$OSV_DB_URL/${e// /%20}/all.zip" "$W/osv-db/osv-scanner/$e/all.zip"
done

# 3. KEV：已被實際利用的漏洞清單，用於排序
get "$KEV_URL" "$W/kev.json"
python3 -c 'import json,sys; assert json.load(open(sys.argv[1]))["vulnerabilities"]' "$W/kev.json"

echo "$TRIVY_VERSION" > "$W/TRIVY_VERSION"
tar -C "$W" -czf "$OUT/vulnfeeds-$D.tgz" trivy-cache osv-db kev.json TRIVY_VERSION
seal "vulnfeeds-$D.tgz"

# 4. 映像包：用摘要值拉取，再加回標籤。內網用 .lock 的映像 ID 驗證（docker save/load 不保留摘要值，但保留 ID）。
if [[ " $* " == *" --images "* ]]; then
  : > "$OUT/images-$D.lock"; tags=()
  for k in $IMAGE_KEYS; do
    i=${k}_IMAGE; tag=${!i}; ref=$(pinned "$k")
    docker pull -q "$ref" >/dev/null && docker tag "$ref" "$tag"
    echo "$tag $(docker image inspect -f '{{.Id}}' "$tag")" >> "$OUT/images-$D.lock"; tags+=("$tag")
  done
  docker save -o "$OUT/images-$D.tar" "${tags[@]}"
  seal "images-$D.tar"; seal "images-$D.lock"
fi

# 5. 執行檔包：對照 sbom.env 的官方 SHA256，不符就停止
if [[ " $* " == *" --tools "* ]]; then
  mkdir -p "$W/tools"
  get "https://github.com/anchore/syft/releases/download/v$SYFT_VERSION/syft_${SYFT_VERSION}_linux_amd64.tar.gz" "$W/syft.tgz"
  get "https://github.com/google/osv-scanner/releases/download/v$OSV_SCANNER_VERSION/osv-scanner_linux_amd64" "$W/tools/osv-scanner"
  sha256sum -c --quiet <<< "$SYFT_SHA256  $W/syft.tgz
$OSV_SCANNER_SHA256  $W/tools/osv-scanner" || { echo "ERR 執行檔 SHA256 與 sbom.env 不符" >&2; exit 1; }
  tar -xzf "$W/syft.tgz" -C "$W/tools" syft
  chmod 755 "$W/tools/"*
  tar -C "$W" -czf "$OUT/tools-$D.tgz" tools
  seal "tools-$D.tgz"
fi
