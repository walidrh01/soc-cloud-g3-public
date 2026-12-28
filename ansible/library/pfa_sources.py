#!/usr/bin/python
"""Add missing PFA inputs without reserializing the rest of ossec.conf."""
import os
import re
import tempfile
import xml.etree.ElementTree as ET

from ansible.module_utils.basic import AnsibleModule


def complete(text, sources):
    # Wazuh accepts several top-level ossec_config sections.
    clean = re.sub(r"<!--.*?-->", lambda m: " " * len(m[0]), text, flags=re.S)
    start = re.search(r"<ossec_config\s*>", clean)
    if not start:
        raise ValueError("Section ossec_config absente")
    tree = ET.fromstring("<root>" + clean + "</root>")
    additions = []
    missing = []
    for path, fmt in sources.items():
        blocks = [b for b in tree.findall("./ossec_config/localfile")
                  if path in [(n.text or "").strip() for n in b.findall("location")]]
        if fmt == "journald":
            blocks = [b for b in blocks if any(
                f.get("field") == "SYSLOG_IDENTIFIER" and "pvedaemon" in (f.text or "")
                for f in b.findall("filter"))]
        if len(blocks) > 1:
            raise ValueError("Source dupliquée : " + path)
        if blocks:
            b = blocks[0]
            if (len(b.findall("location")) != 1 or len(b.findall("log_format")) != 1
                    or b.findtext("log_format", "").strip() != fmt
                    or (fmt == "journald" and (len(b.findall("filter")) != 1
                        or b.findtext("filter", "").strip() != "^pvedaemon$"))):
                raise ValueError("Configuration à vérifier pour " + path)
            continue
        block = ET.Element("localfile")
        ET.SubElement(block, "location").text = path
        ET.SubElement(block, "log_format").text = fmt
        if fmt == "journald":
            ET.SubElement(block, "filter", field="SYSLOG_IDENTIFIER").text = "^pvedaemon$"
        ET.indent(block, space="  ", level=1)
        additions.append("\n  " + ET.tostring(block, encoding="unicode"))
        missing.append(path)
    return text[:start.end()] + "".join(additions) + text[start.end():], missing


def main():
    module = AnsibleModule(argument_spec=dict(sources=dict(type="dict", required=True)),
                           supports_check_mode=True)
    path = "/var/ossec/etc/ossec.conf"
    if os.path.islink(path) or not os.path.isfile(path):
        module.fail_json(msg="ossec.conf absent ou lien symbolique")
    with open(path, "rb") as src:
        original = src.read()
    try:
        candidate, missing = complete(original.decode(), module.params["sources"])
    except (ET.ParseError, ValueError) as exc:
        module.fail_json(msg=str(exc))
    check = ["/var/ossec/bin/wazuh-logcollector", "-t"]
    if not missing or module.check_mode:
        module.run_command(check, check_rc=True)
        module.exit_json(changed=bool(missing), additions=missing)
    with tempfile.NamedTemporaryFile(dir=os.path.dirname(path), delete=False) as tmp:
        module.add_cleanup_file(tmp.name)
        tmp.write(candidate.encode())
    module.run_command(check + ["-c", tmp.name], check_rc=True)
    with open(path, "rb") as src:
        if src.read() != original:
            module.fail_json(msg="Configuration modifiée pendant le contrôle")
    backup = module.backup_local(path)
    module.atomic_move(tmp.name, path)
    module.exit_json(changed=True, additions=missing, backup_file=backup)


if __name__ == "__main__":
    main()
