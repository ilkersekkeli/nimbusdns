#!/usr/bin/env bash
# Coolify sunucusunda root olarak çalıştırın:  bash coolify-prepare.sh <NimbusDNS-IP>
# - /etc/nimbusdns/tls altında sertifika yoksa üretir
# - /etc/nimbusdns/ingest.key yoksa anahtar üretir (varsa aynısını kullanır)
# - Coolify'a yapıştırılacak YAML'ı, değişken içermeyen haliyle ekrana basar
# - Windows toplayıcısı için adres, parmak izi ve anahtarı gösterir
# Çalışan NimbusDNS'e dokunmaz. Tekrar çalıştırmak güvenlidir.
set -euo pipefail

IP="${1:-}"
[ -n "$IP" ] || { echo "Kullanım: bash coolify-prepare.sh <NimbusDNS-IP>   (curl ... | bash -s -- <NimbusDNS-IP>)"; exit 1; }
IMAGE="ghcr.io/ilkersekkeli/nimbusdns:0.6.2-8c87524"
DIR=/etc/nimbusdns
TLS="$DIR/tls"

[ "$(id -u)" -eq 0 ] || { echo "root olarak çalıştırın (sudo bash $0)"; exit 1; }
[ -f "$DIR/nimbus.toml" ] || echo "UYARI: $DIR/nimbus.toml yok; mevcut kurulum bu dosyayı bağlıyor, kontrol edin."

mkdir -p "$TLS"
if [ ! -s "$TLS/nimbus.crt" ] || [ ! -s "$TLS/nimbus.key" ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 825 \
    -subj "/CN=$IP" -addext "subjectAltName=IP:$IP" \
    -keyout "$TLS/nimbus.key" -out "$TLS/nimbus.crt" 2>/dev/null
  echo "Sertifika üretildi: $TLS/nimbus.crt"
fi
chmod 644 "$TLS/nimbus.crt"
chmod 644 "$TLS/nimbus.key"   # konteyner içindeki süreç okuyabilsin (klasör yalnızca root'a açık)
chmod 700 "$TLS"

if [ ! -s "$DIR/ingest.key" ]; then
  openssl rand -hex 32 > "$DIR/ingest.key"
  chmod 600 "$DIR/ingest.key"
  echo "Anahtar üretildi: $DIR/ingest.key"
fi
KEY="$(tr -d '[:space:]' < "$DIR/ingest.key")"
THUMB="$(openssl x509 -in "$TLS/nimbus.crt" -noout -fingerprint -sha1 | cut -d= -f2 | tr -d :)"

echo "Imaj indiriliyor (erişim kontrolü)..."
docker pull -q "$IMAGE" >/dev/null && echo "Imaj tamam: $IMAGE"

cat <<YAML

================ Coolify'a yapıştırılacak YAML (tamamını kopyalayın) ================
services:
  nimbusdns:
    image: $IMAGE
    restart: unless-stopped
    ports:
      - "$IP:53:53/udp"
      - "$IP:53:53/tcp"
      - "$IP:8181:80/tcp"
      - "$IP:8443:8443/tcp"
    environment:
      NIMBUS_INGEST_KEY: "$KEY"
      NIMBUS_dhcp_enabled: "false"
      NIMBUS_webserver_port: "80o,8443os"
      NIMBUS_webserver_tls_cert: /etc/nimbusdns/tls/nimbus.crt
      NIMBUS_webserver_tls_key: /etc/nimbusdns/tls/nimbus.key
    volumes:
      - /etc/nimbusdns/nimbus.toml:/etc/nimbusdns/nimbus.toml
      - /etc/nimbusdns/tls:/etc/nimbusdns/tls:ro
      - nimbusdns-data:/var/lib/nimbusdns

volumes:
  nimbusdns-data:
=====================================================================================

Windows toplayıcısı için:
  ServerUrl             : https://$IP:8443
  CertificateThumbprint : $THUMB
  Anahtar               : $KEY

Deploy sonrası kontrol:
  curl -sk https://$IP:8443/api/health
YAML
