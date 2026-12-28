#!/usr/bin/env bash
set -euo pipefail

if (( EUID != 0 )); then
  printf 'Exécuter avec sudo sur la VM data.\n' >&2
  exit 1
fi

source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
config="$source_dir/pfa-s3.conf"
if [[ ! -r "$config" ]]; then
  printf 'Placer pfa-s3.conf à côté du script.\n' >&2
  exit 1
fi

apt-get update
apt-get install -y nginx

tls_dir=/etc/nginx/pfa-s3-tls
install -d -m 0755 "$tls_dir"
if [[ ! -f "$tls_dir/garage-s3.crt" || ! -f "$tls_dir/garage-s3.key" ]]; then
  (
    umask 077
    openssl req -x509 -newkey rsa:3072 -noenc -sha256 -days 365 \
      -subj '/CN=data.pfa.test' \
      -addext 'subjectAltName=DNS:data.pfa.test,IP:198.51.100.130' \
      -addext 'extendedKeyUsage=serverAuth' \
      -keyout "$tls_dir/garage-s3.key" -out "$tls_dir/garage-s3.crt"
  )
fi
chmod 0600 "$tls_dir/garage-s3.key"
chmod 0644 "$tls_dir/garage-s3.crt"

install -m 0644 "$config" /etc/nginx/conf.d/pfa-s3.conf
default_site=/etc/nginx/sites-enabled/default
if [[ -L "$default_site" && "$(readlink -f "$default_site")" == /etc/nginx/sites-available/default ]]; then
  unlink -- "$default_site"
fi
nginx -t
systemctl enable --now nginx.service
systemctl reload nginx.service
systemctl is-active nginx.service
