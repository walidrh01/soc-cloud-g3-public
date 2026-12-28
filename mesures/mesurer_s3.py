"""PB02 : relever les lectures Nginx, puis comparer Wazuh et SQLite en lecture seule."""
import argparse
import json
import sqlite3
import sys
from collections import defaultdict
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from statistics import mean, median

NGINX = Path("/var/log/nginx/pfa-s3.jsonl")
ALERTS = Path("/var/ossec/logs/alerts/alerts.json")
DB = Path("/var/lib/pfa-tickets/tickets.db")
PATHS = {"/pfa-lab/document-leurre.txt": "leurre",
         "/pfa-lab/document-temoin.txt": "témoin"}


def utc(value):
    t = datetime.fromisoformat(value)
    if t.tzinfo is None:
        # SQLite CURRENT_TIMESTAMP utilise UTC, à la seconde.
        return t.replace(tzinfo=timezone.utc)
    return t.astimezone(timezone.utc)


def lines(path):
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            if line.strip():
                yield json.loads(line)


def sample(path, start, count):
    rows = {}
    for event in lines(path):
        if (event.get("pfa_source") != "garage_s3" or event.get("pfa_method") != "GET"
                or str(event.get("pfa_status")) != "200" or event.get("pfa_path") not in PATHS
                or event.get("pfa_src_ip") != "198.51.100.130"
                or utc(event["pfa_time"]).timestamp() < start):
            continue
        key = event["pfa_request_id"]
        if not key or key in rows:
            raise ValueError("Identifiant Nginx absent ou dupliqué")
        rows[key] = {"type": PATHS[event["pfa_path"]], "utc": event["pfa_time"]}
    for kind in PATHS.values():
        n = sum(row["type"] == kind for row in rows.values())
        if n != count:
            raise ValueError(f"{kind} : {n} lectures trouvées, {count} attendues. Vérifier le journal et la période.")
    return rows


def stats(label, values):
    if not values:
        print(label, "— aucune mesure valide")
        return
    print(f"{label} (n={len(values)}) : moyenne {mean(values):.1f} s | "
          f"médiane {median(values):.1f} s | max {max(values):.1f} s")


def report(rows, alerts, database):
    matched = defaultdict(dict)
    for event in lines(alerts):
        key = (event.get("data") or {}).get("pfa_request_id")
        if (key in rows and str(event["rule"]["id"]) == "100008"
                and event["agent"]["name"] == "data"):
            matched[key][event["id"]] = utc(event["timestamp"])
    counts = defaultdict(int)
    detection, ticketing, total = [], [], []
    linked = 0
    print("UTC source | type | requête | alertes | ticket | détection | ticketing")
    with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("PRAGMA query_only=ON")
        for key, row in rows.items():
            kind = row["type"]
            events = matched[key]
            counts[kind] += int(bool(events))
            prefix = f"{row['utc']} | {kind} | {key[:10]} | {len(events)}"
            if not events:
                print(prefix, "| —")
                continue
            aid, alert = min(events.items(), key=lambda item: item[1])
            ticket = db.execute(
                "SELECT id, creation FROM tickets WHERE origine='Wazuh' "
                "AND alerte=? AND regle='100008' AND agent='data'", (aid,)).fetchone()
            source = utc(row["utc"])
            d = (alert - source).total_seconds()
            t = (utc(ticket[1]) - alert).total_seconds() if ticket else None
            name = f"INC-{ticket[0]:04d}" if ticket else "absent"
            print(prefix, "|", name, "|", f"{d:.2f} s", "|", f"{t:.2f} s" if ticket else "—")
            if kind == "leurre":
                linked += int(bool(ticket))
                if d >= 0:
                    detection.append(d)
                if t is not None and t >= 0:
                    ticketing.append(t)
                    if d >= 0:
                        total.append(d + t)
            if d < 0 or (t is not None and t < 0):
                print("  Délai négatif exclu : vérifier les horloges et la précision à la seconde.")
    for kind, label in (("leurre", "Leurres détectés"), ("témoin", "Faux positifs sur témoins")):
        n = sum(row["type"] == kind for row in rows.values())
        if n:
            print(f"{label} : {counts[kind]}/{n} ({100*counts[kind]/n:.1f} %)")
    print(f"Tickets associés à la première alerte de chaque leurre détecté : {linked}/{counts['leurre']}")
    stats("Lecture → alerte", detection)
    stats("Alerte → ticket", ticketing)
    stats("Lecture → ticket", total)
    print("Journal Wazuh courant uniquement. Délais approximatifs, précision source et SQLite à la seconde.")


def resolution(database):
    with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        rows = db.execute("""
            SELECT t.id, t.creation, MAX(h.date_utc)
            FROM tickets t JOIN historique h ON h.ticket=t.id
            WHERE t.origine='Wazuh' AND t.regle='100008' AND t.agent='data'
              AND t.statut='Résolu' AND h.statut='Résolu'
            GROUP BY t.id ORDER BY t.id
        """)
        delays = []
        for tid, start, end in rows:
            delay = (utc(end) - utc(start)).total_seconds()
            if delay >= 0:
                delays.append(delay)
                print(f"INC-{tid:04d} | {start} → {end} UTC | {delay:.0f} s")
        stats("Création → résolution, tous les tickets Wazuh 100008 résolus hors démo", delays)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--depuis", type=int, help="Sur data, début en secondes Unix")
    group.add_argument("--bilan", type=Path, help="Sur soc, fichier des lectures JSON")
    group.add_argument("--resolution", action="store_true", help="Historique des tickets S3 résolus")
    parser.add_argument("--nombre", type=int, default=3)
    args = parser.parse_args()
    try:
        if args.resolution:
            resolution(DB)
        elif args.depuis is not None:
            print(json.dumps(sample(NGINX, args.depuis, args.nombre)))
        else:
            report(json.loads(args.bilan.read_text(encoding="utf-8")), ALERTS, DB)
    except (OSError, sqlite3.Error, ValueError, KeyError) as exc:
        sys.exit(f"Mesure interrompue : {exc}")
