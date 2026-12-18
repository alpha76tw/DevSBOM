#!/usr/bin/env bash
# 在「內網 SBOM 服務器」以 root 執行。驗證情資包，切換 Trivy 與 OSV 漏洞庫，重新啟動 Trivy。
# 用法：./feeds-load.sh vulnfeeds-YYYYMMDD.tgz
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
SBOM_ENV=${SBOM_ENV:-$HERE/../sbom.env}
source "$SBOM_ENV"
PKG=${1:?用法：$0 vulnfeeds-YYYYMMDD.tgz}
CACHE=$SBOM_ROOT/trivy-cache

(cd "$(dirname "$PKG")" && sha256sum -c --quiet "$(basename "$PKG").sha256") \
  || { echo "ERR 校驗碼不符，拒絕使用 $PKG" >&2; exit 1; }

NEW=$(mktemp -d "$SBOM_ROOT/.feeds.XXXX"); trap 'rm -rf "$NEW"' EXIT
tar -C "$NEW" -xzf "$PKG"
[ -s "$NEW/trivy-cache/db/trivy.db" ] && [ -s "$NEW/trivy-cache/db/metadata.json" ] \
  || { echo "ERR 情資包缺少 Trivy 漏洞庫" >&2; exit 1; }
[ -n "$(find "$NEW/osv-db/osv-scanner" -name all.zip -size +0 2>/dev/null)" ] \
  || { echo "ERR 情資包缺少 OSV 漏洞庫" >&2; exit 1; }
want=$(cat "$NEW/TRIVY_VERSION")
[ "$want" = "$TRIVY_VERSION" ] || { echo "ERR 版本不符：情資包 Trivy $want，sbom.env $TRIVY_VERSION" >&2; exit 1; }

# 先放好新版，再換名稱；保留前一版可回退（mv X.old X）
chmod -R a+rX "$NEW"
swap(){ rm -rf "$2.old"; if [ -d "$2" ]; then mv "$2" "$2.old"; fi; mv "$1" "$2"; }
swap "$NEW/trivy-cache" "$CACHE"
swap "$NEW/osv-db" "$SBOM_ROOT/osv-db"
install -D -m 644 "$NEW/kev.json" "$SBOM_ROOT/feeds/kev.json"
date -Is > "$SBOM_ROOT/feeds/LOADED_AT"

# 掛載點換成新目錄後，容器要重啟才看得到
c=(docker compose -f "$HERE/../server/compose.yaml" --env-file "$SBOM_ENV")
if grep -q . <<< "$("${c[@]}" ps --status running -q trivy 2>/dev/null)"; then "${c[@]}" restart trivy; fi
echo "已載入 $(basename "$PKG")，漏洞庫更新於 $(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["UpdatedAt"])' "$CACHE/db/metadata.json")"
