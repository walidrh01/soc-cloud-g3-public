#!/usr/bin/env bash
set -euo pipefail

if (( EUID != 0 )); then
  printf 'Exécuter avec sudo ou dans le shell root de pve-lab.\n' >&2
  exit 1
fi

package=${1:?Indiquer le fichier wazuh-agent_4.14.11-1_amd64.deb}
checksum=be316bf792cf03c5af52d82b989d73771c47d3aab3e847bd97d5bfe65903fb3d510d5959348d69a3d23ab8e648161c716dd07e1d261856538315918e8e370ca6
printf '%s  %s\n' "$checksum" "$package" | sha512sum --check
if [[ "$(dpkg-query -W -f='${db:Status-Status} ${Version}' wazuh-agent 2>/dev/null || true)" != 'installed 4.14.11-1' ]]; then
  WAZUH_MANAGER=198.51.100.129 WAZUH_AGENT_NAME=pve-lab dpkg -i "$package"
fi

config=/var/ossec/etc/ossec.conf
staged_config=$(mktemp /var/ossec/etc/.pfa-ossec.XXXXXX)
trap 'rm -f -- "$staged_config"' EXIT
python3 - "$config" "$staged_config" <<'PY'
from pathlib import Path
import sys

source, target = map(Path, sys.argv[1:])
current = source.read_text(encoding="utf-8")
opening = "<ossec_config>"
marker = '<filter field="SYSLOG_IDENTIFIER">^pvedaemon$</filter>'
if opening not in current:
    sys.exit("Balise <ossec_config> absente de la configuration.")
if marker not in current:
    localfile = f"""
  <localfile>
    <location>journald</location>
    <log_format>journald</log_format>
    {marker}
  </localfile>
"""
    current = current.replace(opening, opening + localfile, 1)
target.write_text(current, encoding="utf-8")
PY

/var/ossec/bin/wazuh-logcollector -t -c "$staged_config"
chmod --reference="$config" "$staged_config"
chown --reference="$config" "$staged_config"
mv -- "$staged_config" "$config"
systemctl daemon-reload
systemctl enable wazuh-agent.service
systemctl restart wazuh-agent.service
systemctl is-active wazuh-agent.service
