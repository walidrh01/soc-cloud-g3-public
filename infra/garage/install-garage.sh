#!/usr/bin/env bash
set -euo pipefail

if (( EUID != 0 )); then
  printf 'Exécuter avec sudo sur la VM data.\n' >&2
  exit 1
fi

if [[ "$(uname -m)" != x86_64 ]]; then
  printf 'Cette installation Garage cible Ubuntu amd64.\n' >&2
  exit 1
fi

version=v2.6.0
checksum=c270bd65431ca32f0b0d5df23bab71e3b64a08517fdf9037968f146ed17c51c7
download_dir=$(mktemp -d)
trap 'rm -f -- "$download_dir/garage" "$download_dir/garage.toml"; rmdir -- "$download_dir"' EXIT

curl --fail --silent --show-error --location --output "$download_dir/garage" \
  "https://garagehq.deuxfleurs.fr/_releases/$version/x86_64-unknown-linux-musl/garage"
printf '%s  %s\n' "$checksum" "$download_dir/garage" | sha256sum --check
install -m 0755 "$download_dir/garage" /usr/local/bin/garage

if ! id garage >/dev/null 2>&1; then
  useradd --system --user-group --home-dir /var/lib/garage --shell /usr/sbin/nologin garage
fi

if [[ ! -e /etc/garage.toml ]]; then
  rpc_secret=$(openssl rand -hex 32)
  cat > "$download_dir/garage.toml" <<EOF
metadata_dir = "/var/lib/garage/meta"
data_dir = "/var/lib/garage/data"
db_engine = "sqlite"
replication_factor = 1
rpc_bind_addr = "127.0.0.1:3901"
rpc_public_addr = "127.0.0.1:3901"
rpc_secret = "$rpc_secret"

[s3_api]
s3_region = "garage"
api_bind_addr = "127.0.0.1:3900"
EOF
  install -o root -g garage -m 0640 "$download_dir/garage.toml" /etc/garage.toml
fi

cat > /etc/systemd/system/garage.service <<'EOF'
[Unit]
Description=Garage S3 pour le laboratoire G3
After=network.target

[Service]
ExecStart=/usr/local/bin/garage server
User=garage
Group=garage
StateDirectory=garage
StateDirectoryMode=0750
ProtectSystem=strict
ProtectHome=yes
NoNewPrivileges=yes
Restart=on-failure
LimitNOFILE=42000

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now garage.service
systemctl is-active garage.service
