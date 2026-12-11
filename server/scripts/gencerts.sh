#!/usr/bin/env bash
# Генерація власного центру сертифікації (CA) і серверного сертифіката з SAN.
# Додатково створюється "чужий" самопідписаний сертифікат для негативного тесту перевірки на клієнті.
# Використання: bash server/scripts/gencerts.sh [додаткові IP через кому]
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p certs && cd certs
umask 077

EXTRA_IPS="${1:-}"
SAN="DNS:localhost,DNS:secure-server,IP:127.0.0.1,IP:10.10.0.10,IP:172.28.0.10"
if [[ -n "$EXTRA_IPS" ]]; then
  for ip in ${EXTRA_IPS//,/ }; do SAN="$SAN,IP:$ip"; done
fi

# 1. Кореневий CA (RSA-4096, 10 років)
openssl genrsa -out ca.key 4096 2>/dev/null
openssl req -x509 -new -key ca.key -sha256 -days 3650 -subj "/C=UA/O=SecureNetLab/CN=SecureNetLab Root CA" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" -out ca.crt

# 2. Ключ сервера (ECDSA P-256) і запит на підпис
openssl ecparam -name prime256v1 -genkey -noout -out server.key
openssl req -new -key server.key -subj "/C=UA/O=SecureNetLab/CN=secure-server" -out server.csr

# 3. Сертифікат сервера, підписаний CA (825 днів — максимум, який приймають браузери)
cat > server.ext <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=$SAN
EOF
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out server.crt \
  -days 825 -sha256 -extfile server.ext 2>/dev/null

# 4. "Чужий" самопідписаний сертифікат (клієнт ПОВИНЕН його відхилити)
openssl req -x509 -newkey rsa:2048 -nodes -keyout rogue.key -out rogue.crt -days 30 \
  -subj "/CN=secure-server" -addext "subjectAltName=$SAN" 2>/dev/null

rm -f server.csr server.ext
chmod 600 *.key
chmod 644 *.crt
openssl verify -CAfile ca.crt server.crt
echo "SAN: $SAN"
echo "Сертифікати створено в server/certs"
