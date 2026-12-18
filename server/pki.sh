#!/usr/bin/env bash
# 內部 CA 與憑證。在 SBOM 服務器以 root 執行。
#   pki.sh init            建立 CA 與服務器憑證（已存在就不動）
#   pki.sh client <名稱>   簽發用戶端憑證（給跳板機上傳 SBOM 用）
set -euo pipefail
source "${SBOM_ENV:-$(dirname "$0")/../sbom.env}"
PKI=$SBOM_ROOT/pki
CA_DAYS=3650
CERT_DAYS=825                      # 瀏覽器接受的伺服器憑證上限
umask 077
mkdir -p "$PKI"

issue(){  # $1=名稱 $2=extendedKeyUsage $3=subjectAltName（可空）
  local n=$1 ext
  ext="basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=$2${3:+
subjectAltName=$3}"
  openssl req -new -newkey rsa:3072 -nodes -keyout "$PKI/$n.key" -subj "/CN=$n" -out "$PKI/$n.csr" 2>/dev/null
  openssl x509 -req -in "$PKI/$n.csr" -CA "$PKI/ca.crt" -CAkey "$PKI/ca.key" -CAcreateserial \
    -days "$CERT_DAYS" -extfile <(echo "$ext") -out "$PKI/$n.crt" 2>/dev/null
  rm -f "$PKI/$n.csr"
}

case ${1:-} in
  init)
    if [ ! -s "$PKI/ca.crt" ]; then
      openssl req -x509 -newkey rsa:4096 -nodes -days "$CA_DAYS" -subj "/CN=SBOM Internal CA" \
        -keyout "$PKI/ca.key" -out "$PKI/ca.crt" 2>/dev/null
      echo "已建立 CA：$PKI/ca.crt"
    fi
    [ -s "$PKI/server.crt" ] || { issue server serverAuth "DNS:$SBOM_FQDN"; echo "已簽發服務器憑證：$SBOM_FQDN"; }
    # nginx 以非 root 讀取；只開放憑證與服務器私鑰，CA 私鑰維持 600
    chmod 644 "$PKI/ca.crt" "$PKI/server.crt" "$PKI/server.key"
    ;;
  client)
    n=${2:?用法：$0 client <名稱>}
    [[ $n =~ ^[a-zA-Z0-9._-]+$ ]] || { echo "ERR 名稱只能用英數字 . _ -" >&2; exit 1; }
    [ -s "$PKI/$n.crt" ] && { echo "ERR 已存在：$PKI/$n.crt" >&2; exit 1; }
    issue "$n" clientAuth ""
    echo "已簽發：$PKI/$n.crt、$PKI/$n.key。複製到跳板機（連同 ca.crt），然後刪除服務器上的 $n.key。"
    ;;
  *) echo "用法：$0 init | client <名稱>" >&2; exit 1 ;;
esac
