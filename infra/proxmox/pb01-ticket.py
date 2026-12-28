"""Import unique du scénario synthétique PB01 dans le registre local."""
from contextlib import closing
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
import re
import sys


def event(text):
    blocks = re.split(r'\*\*Phase 1:', text)[1:]
    matches = []
    for block in blocks:
        decoded, sep, rules = block.partition('**Phase 3:')
        if sep and re.search(r"(?m)^\s*id: '100001'", rules):
            matches.append((decoded, rules))
    if len(matches) != 1:
        raise ValueError("Une seule correspondance 100001 attendue dans wazuh-logtest.")
    decoded, rules = matches[0]
    if not all(x in decoded for x in ("user=pfa-pb01@pve ", "dstuser: 'pfa-pb01'",
                                      "192.0.2.20", "refus synthetique", "pve-lab")):
        raise ValueError("Scénario PB01 non reconnu.")
    if not re.search(r"(?m)^\s*level: '7'", rules):
        raise ValueError("Niveau inattendu.")
    return dict(id="pb01-logtest-001", timestamp="Simulation wazuh-logtest",
                agent={"name": "pve-lab (simulation)"},
                rule={"id": "100001", "level": 7,
                      "description": "PB01 • Refus Proxmox répétés sur pfa-pb01@pve"},
                data={"dstuser": "pfa-pb01@pve", "srcip": "192.0.2.20"})


def save(app, alert):
    with closing(app.connect()) as db, db:
        added = app.add(db, alert, "Démo")
        row = db.execute("SELECT id,statut FROM tickets WHERE origine=? AND alerte=?",
                         ("Démo", alert["id"])).fetchone()
        print(f"INC-{row['id']:04d} | Démo PB01 | {row['statut']} |",
              "créé" if added else "déjà présent")


if __name__ == "__main__":
    try:
        alert = event(sys.stdin.read())
    except ValueError as error:
        sys.exit(str(error))
    sys.path.insert(0, "/usr/local/bin")
    loader = SourceFileLoader("pfa_app", "/usr/local/bin/pfa-tickets")
    app = module_from_spec(spec_from_loader(loader.name, loader))
    loader.exec_module(app)
    save(app, alert)
