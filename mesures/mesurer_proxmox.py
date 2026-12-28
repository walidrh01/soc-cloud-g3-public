"""Mesurer les alertes de la VM 101 sur SOC, sans modifier les journaux."""
import argparse
from datetime import datetime
import json
from pathlib import Path
from statistics import mean, median
import sys

RULES = {"qmsnapshot": "100006", "qmdelsnapshot": "100005"}
SOURCE = Path("/var/log/pfa-proxmox.jsonl")
ALERTS = Path("/var/ossec/logs/alerts/alerts.json")


def records(path):
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            if line.strip():
                yield json.loads(line)


def analyse(tasks, alerts, start, end, expected):
    selected = {}
    for task in tasks:
        if (task.get("pfa_source") != "proxmox_task"
                or task.get("pfa_transport") != "proxmox_api"
                or task.get("pfa_vm_id") != "101" or task.get("pfa_result") != "OK"
                or task.get("pfa_action") not in RULES):
            continue
        finished = datetime.fromisoformat(task["pfa_ended_at"])
        if start <= finished.timestamp() <= end:
            selected[task["pfa_task_id"]] = (task["pfa_action"], finished)
    hits = {}
    for alert in alerts:
        key = (alert.get("data") or {}).get("pfa_task_id")
        if key not in selected or alert.get("agent", {}).get("name") != "soc":
            continue
        if str(alert["rule"]["id"]) != RULES[selected[key][0]]:
            continue
        hits.setdefault(key, []).append(datetime.fromisoformat(alert["timestamp"]))
    complete = True
    for action, rid in RULES.items():
        group = sorted((dt, key) for key, (act, dt) in selected.items() if act == action)
        delays = []
        print(f"\n{action} | règle {rid} | {len(group)} tâche(s) sur {expected} attendues")
        for dt, key in group:
            times = hits.get(key, [])
            if not times:
                print(dt.isoformat(), key, "alerte absente du journal courant")
                continue
            delay = (min(times) - dt).total_seconds()
            print(dt.isoformat(), key, f"{delay:.2f} s | {len(times)} alerte(s)")
            if delay >= 0:
                delays.append(delay)
            else:
                print("Délai négatif exclu. Vérifier les horloges.")
        if len(group) != expected or len(delays) != expected:
            complete = False
            print("Série incomplète ou ambiguë. Moyenne non publiée.")
        else:
            print(f"n={expected} | moyenne {mean(delays):.1f} s | médiane {median(delays):.1f} s | max {max(delays):.1f} s")
    return complete


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--debut", required=True, type=int, help="Seconde Unix de début")
    parser.add_argument("--fin", required=True, type=int, help="Seconde Unix de fin")
    parser.add_argument("--nombre", type=int, default=3, help="Nombre attendu par action")
    args = parser.parse_args()
    if args.nombre < 1 or args.fin < args.debut:
        parser.error("Vérifier les bornes et le nombre de tâches.")
    try:
        ok = analyse(records(SOURCE), records(ALERTS), args.debut, args.fin, args.nombre)
    except (OSError, ValueError, KeyError) as error:
        sys.exit(f"Lecture interrompue : {error}")
    sys.exit(0 if ok else 1)
