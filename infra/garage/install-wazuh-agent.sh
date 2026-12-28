#!/usr/bin/env bash
set -euo pipefail

if (( EUID != 0 )); then
  printf 'Exécuter avec sudo sur la VM data.\n' >&2
  exit 1
fi

version=4.14.11
package="wazuh-agent_${version}-1_amd64.deb"
work_dir=$(mktemp -d)
config=/var/ossec/etc/ossec.conf
staged_config=
trap 'rm -f -- "$work_dir/$package" "$work_dir/$package.sha512"; rmdir -- "$work_dir"; if [[ -n "$staged_config" ]]; then rm -f -- "$staged_config"; fi' EXIT

if [[ "$(dpkg-query -W -f='${Version}' wazuh-agent 2>/dev/null || true)" != "$version-1" ]]; then
  curl --fail --silent --show-error --location --output "$work_dir/$package" \
    "https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/$package"
  curl --fail --silent --show-error --location --output "$work_dir/$package.sha512" \
    "https://packages.wazuh.com/4.x/checksums/wazuh/$version/$package.sha512"
  checksum=$(awk 'NR == 1 {print $1}' "$work_dir/$package.sha512")
  if [[ ! "$checksum" =~ ^[[:xdigit:]]{128}$ ]]; then
    printf 'Empreinte SHA-512 Wazuh invalide.\n' >&2
    exit 1
  fi
  printf '%s  %s\n' "$checksum" "$work_dir/$package" | sha512sum --check
  chmod 0711 "$work_dir"
  chmod 0644 "$work_dir/$package"
  WAZUH_MANAGER=198.51.100.129 WAZUH_AGENT_NAME=data apt-get install -y "$work_dir/$package"
fi

staged_config=$(mktemp /var/ossec/etc/.pfa-ossec.XXXXXX)
python3 - "$config" "$staged_config" <<'PY'
from pathlib import Path
import sys

source, target = map(Path, sys.argv[1:])
current = source.read_text(encoding="utf-8")
opening = "<ossec_config>"
if opening not in current:
    sys.exit("Balise <ossec_config> absente de la configuration.")
for log_path in ("/var/log/nginx/pfa-s3.jsonl", "/var/log/pfa-s3-volume.jsonl"):
    if Path(log_path).is_file() and log_path not in current:
        localfile = f"""
  <localfile>
    <location>{log_path}</location>
    <log_format>json</log_format>
  </localfile>
"""
        current = current.replace(opening, opening + localfile, 1)
target.write_text(current, encoding="utf-8")
PY

/var/ossec/bin/wazuh-logcollector -t -c "$staged_config"
chmod --reference="$config" "$staged_config"
chown --reference="$config" "$staged_config"
mv -- "$staged_config" "$config"
staged_config=

systemctl daemon-reload
systemctl enable wazuh-agent.service
systemctl restart wazuh-agent.service
systemctl is-active wazuh-agent.service
