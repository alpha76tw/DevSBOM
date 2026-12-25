#!/usr/bin/env bash
# 在「目標主機」以 root 執行。只讀取系統，不安裝、不修改任何東西。
# 用法：bash collect-linux.sh [輸出目錄]
# 產出：<host>.host.cdx.json  主機 SBOM（OS 套件 + 應用程式庫）
#       <host>.img-*.cdx.json 每個「執行中」容器映像的 SBOM
#       <host>.services.tsv   在線服務對照：埠 → 程序 → 執行檔 → 套件
#       <host>.meta.txt / SHA256SUMS
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
SYFT=${SYFT:-$HERE/syft}
OUT=${1:-/tmp/sbom-out}
TMO=${TMO:-1800}                       # 單次掃描上限（秒）
export SYFT_CHECK_FOR_APP_UPDATE=false # 內網不連外檢查更新
H=$(hostname -s)
mkdir -p "$OUT"

# 低優先權執行，避免影響線上服務。
# ponytail: 沒有記憶體上限；大型主機可改用 systemd-run --scope -p MemoryMax=1G
run(){ nice -n 19 ionice -c3 timeout "$TMO" "$@"; }
command -v ionice >/dev/null || run(){ nice -n 19 timeout "$TMO" "$@"; }

# 1. 空間檢查：至少 500MB
avail=$(df -Pk "$OUT" | awk 'NR==2{print $4}')
[ "$avail" -gt 512000 ] || { echo "ERR 輸出目錄空間不足 500MB：$OUT" >&2; exit 2; }

# 2. 排除：虛擬檔案系統、輸出目錄、容器儲存（映像另外掃）、網路掛載
# syft 規定排除樣式以 ./ 開頭（相對於掃描根目錄 /）
EX=(--exclude './proc/**' --exclude './sys/**' --exclude './dev/**' --exclude './run/**'
    --exclude ".$OUT/**" --exclude './var/lib/docker/**' --exclude './var/lib/containerd/**')
while read -r m; do [ -n "$m" ] && EX+=(--exclude ".$m/**"); done \
  < <(findmnt -rn -t nfs,nfs4,cifs,smbfs,fuse.sshfs,glusterfs,ceph -o TARGET 2>/dev/null || true)

# 3. 主機 SBOM
run "$SYFT" scan dir:/ "${EX[@]}" --source-name "$H" -o cyclonedx-json="$OUT/$H.host.cdx.json"

# 4. 執行中的容器映像（只掃正在跑的，不掃整個映像庫）
if command -v docker >/dev/null && docker info >/dev/null 2>&1; then
  docker ps --format '{{.Image}}' | sort -u | while read -r img; do
    f=$(tr '/:@' '___' <<<"$img")
    run "$SYFT" scan "docker:$img" -o cyclonedx-json="$OUT/$H.img-$f.cdx.json" \
      || echo "WARN 映像掃描失敗：$img" >&2
  done
fi

# 5. 在線服務對照：哪個元件真的在對外提供服務
# rpm 查無套件時把訊息印到 stdout，所以要看結束碼；--qf 只取套件名，才能和 SBOM 對上
owner(){
  local p
  [ "$1" != - ] || { echo -; return; }
  p=$(dpkg -S "$1" 2>/dev/null | head -1 | cut -d: -f1) || true
  [ -n "$p" ] || p=$(rpm -qf --qf '%{NAME}\n' "$1" 2>/dev/null) || p=
  p=${p%%$'\n'*}; echo "${p:--}"
}
{
  printf 'proto\tlisten\tprocess\texe\tpackage\n'
  { ss -Hltnup 2>/dev/null || echo "WARN 沒有 ss 指令，略過服務對照" >&2; } | while read -r proto _ _ _ local _ proc; do
    pid=$(grep -o 'pid=[0-9]*' <<<"$proc" | head -1 | cut -d= -f2 || true)
    name=$(grep -o '"[^"]*"' <<<"$proc" | head -1 | tr -d '"' || true)
    exe=-; [ -n "$pid" ] && exe=$(readlink -f "/proc/$pid/exe" 2>/dev/null || echo -)
    printf '%s\t%s\t%s\t%s\t%s\n' "$proto" "$local" "${name:--}" "$exe" "$(owner "$exe")"
  done | sort -u
} > "$OUT/$H.services.tsv"

# 6. 主機資訊與校驗碼
{ echo "host=$H"; echo "collected=$(date -Is)"; grep '^PRETTY_NAME=' /etc/os-release || true
  echo "kernel=$(uname -r)"; } > "$OUT/$H.meta.txt"
(cd "$OUT" && sha256sum ./*.json ./*.tsv ./*.txt > SHA256SUMS)
echo "DONE $H $(ls "$OUT" | wc -l) files"
