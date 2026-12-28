#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
if ! python3 -c 'import reportlab' 2>/dev/null || [ ! -f /usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf ]; then
  apt-get update
  apt-get install -y python3-reportlab fonts-dejavu-core
fi
python3 -c 'import sqlite3, sys; assert sys.version_info >= (3,10); print("SQLite",sqlite3.sqlite_version)'
python3 -B -m unittest -v test_tickets
getent group wazuh >/dev/null
if ! id pfa-tickets >/dev/null 2>&1; then
  useradd --system --user-group --home-dir /var/lib/pfa-tickets --no-create-home --shell /usr/sbin/nologin pfa-tickets
fi
install -d -m 0700 -o pfa-tickets -g pfa-tickets /var/lib/pfa-tickets
if [ -f /var/lib/pfa-tickets/tickets.db ]; then
  umask 077
  python3 - <<'PY'
from datetime import datetime
import sqlite3
path = '/root/pfa-tickets-' + datetime.now().strftime('%Y%m%d-%H%M%S-%f') + '.db'
with sqlite3.connect('/var/lib/pfa-tickets/tickets.db') as src, sqlite3.connect(path) as dst:
    src.backup(dst)
print('Sauvegarde SQLite',path)
PY
  umask 022
fi
install -m 0644 -o root -g root soc_pdf.py /usr/local/bin/soc_pdf.py
install -m 0644 -o root -g root soc_ui.py /usr/local/bin/soc_ui.py
install -m 0755 -o root -g root tickets.py /usr/local/bin/pfa-tickets
for mode in web collect; do
  unit="/etc/systemd/system/pfa-tickets-$mode.service"
  cat > "$unit" <<EOF
[Unit]
Description=Tickets PFA ($mode)
After=local-fs.target
[Service]
User=pfa-tickets
Group=pfa-tickets
UMask=0077
ExecStart=/usr/local/bin/pfa-tickets $mode
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/pfa-tickets
ProtectHome=yes
PrivateTmp=yes
EOF
  if [ "$mode" = collect ]; then
    cat >> "$unit" <<EOF
Type=oneshot
SupplementaryGroups=wazuh
PrivateNetwork=yes
EOF
  else
    cat >> "$unit" <<EOF
Restart=on-failure
RestartSec=5
[Install]
WantedBy=multi-user.target
EOF
  fi
done
cat >/etc/systemd/system/pfa-tickets-collect.timer <<EOF
[Unit]
Description=Import des alertes Wazuh dans SQLite
[Timer]
OnActiveSec=5s
OnUnitInactiveSec=15s
AccuracySec=1s
[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl start pfa-tickets-collect.service || {
  journalctl -u pfa-tickets-collect.service -n 12 --no-pager
  exit 1
}
systemctl enable pfa-tickets-web.service pfa-tickets-collect.timer
systemctl restart pfa-tickets-web.service pfa-tickets-collect.timer
python3 - <<'PY'
from urllib.request import urlopen
from time import sleep
for i in range(10):
    try:
        with urlopen('http://127.0.0.1:8787/', timeout=3) as r:
            assert b'/connexion' in r.read()
            print('Interface locale disponible')
            break
    except OSError:
        if i == 9:
            raise
        sleep(0.5)
PY
