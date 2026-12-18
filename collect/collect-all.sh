#!/usr/bin/env bash
# 在「跳板機」執行。透過 SSH 逐台收集 Linux 主機 SBOM，不在目標主機留下任何檔案。
# 用法：./collect-all.sh hosts.txt [並行數，預設 3]
# hosts.txt 每行：主機  使用者      （# 開頭為註解；使用者需有免密碼 sudo）
# 需要：同目錄放 syft（Linux 靜態執行檔）與 collect-linux.sh；跳板機已設好 SSH 金鑰。
set -uo pipefail
LIST=${1:?用法：$0 hosts.txt [並行數]}; N=${2:-3}
HERE=$(cd "$(dirname "$0")" && pwd); export HERE
export DEST=${DEST:-$HERE/out/$(date +%Y%m%d-%H%M)}
mkdir -p "$DEST"
source "${SBOM_ENV:-$HERE/../sbom.env}"
[ -x "$HERE/syft" ] || { echo "ERR 找不到 $HERE/syft（從 tools-*.tgz 取出）" >&2; exit 1; }
# 送到每台主機前確認版本：syft 會以 root 在全部主機上執行
[ "$("$HERE/syft" version | awk '/^Version:/{print $2}')" = "$SYFT_VERSION" ] \
  || { echo "ERR $HERE/syft 不是 sbom.env 指定的 $SYFT_VERSION" >&2; exit 1; }

one(){
  set -o pipefail
  # /tmp 若掛 noexec，設 REMOTE_TMP=/var/tmp 之類可執行的目錄
  local host=$1 user=$2 r=${REMOTE_TMP:-/tmp}/sbom.$RANDOM$RANDOM st=FAIL
  local ssh=(ssh -o BatchMode=yes -o ConnectTimeout=10 "$user@$host")
  mkdir -p "$DEST/$host"
  {
    echo "== $host $(date -Is)"
    if "${ssh[@]}" "mkdir -m 700 $r" &&
       scp -q -o BatchMode=yes "$HERE/syft" "$HERE/collect-linux.sh" "$user@$host:$r/" &&
       "${ssh[@]}" "sudo -n bash $r/collect-linux.sh $r/out >&2 && sudo -n tar -C $r/out -cf - ." \
         | tar -C "$DEST/$host" -xf - &&
       (cd "$DEST/$host" && sha256sum -c --quiet SHA256SUMS)
    then st=OK; fi
    "${ssh[@]}" "sudo -n rm -rf -- $r" || echo "WARN 遠端暫存未清除：$host:$r"
    echo "$st $host"
  } > "$DEST/$host.log" 2>&1
  tail -n1 "$DEST/$host.log"
}
export -f one

grep -vE '^\s*(#|$)' "$LIST" | xargs -P "$N" -L1 bash -c 'one "$@"' _ | tee "$DEST/summary.txt"
echo "結果：$(grep -c '^OK' "$DEST/summary.txt") 成功 / $(grep -c '^FAIL' "$DEST/summary.txt") 失敗 → $DEST"
