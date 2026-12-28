#!/usr/bin/env bash
set -euo pipefail

if (( EUID != 0 )); then
  printf 'Exécuter avec sudo sur la VM data.\n' >&2
  exit 1
fi

source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
install -m 0755 "$source_dir/s3-volume.py" /usr/local/bin/pfa-s3-volume
touch /var/log/pfa-s3-volume.jsonl
chmod 0640 /var/log/pfa-s3-volume.jsonl

cat > /etc/systemd/system/pfa-s3-volume.service <<'EOF'
[Unit]
Description=Calcul du volume de lecture Garage par minute

[Service]
Type=oneshot
ExecStart=/usr/local/bin/pfa-s3-volume
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/log/pfa-s3-volume.jsonl
EOF

cat > /etc/systemd/system/pfa-s3-volume.timer <<'EOF'
[Unit]
Description=Évalue le volume de lecture Garage toutes les 15 secondes

[Timer]
OnActiveSec=5s
OnUnitActiveSec=15s
AccuracySec=1s

[Install]
WantedBy=timers.target
EOF

systemctl daemon-reload
systemctl start pfa-s3-volume.service
systemctl enable --now pfa-s3-volume.timer
systemctl is-active pfa-s3-volume.timer
