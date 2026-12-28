"""Rejouer les journaux fictifs dans wazuh-logtest sur le gestionnaire."""
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import subprocess
import sys


def fixture(name):
    return (Path(__file__).resolve().parent / "fixtures" / name).read_text(
        encoding="utf-8").splitlines()


def cases():
    # Chaque liste contient les événements d'une seule session logtest.
    # Les indices des événements positifs commencent à 1.
    auth = fixture("proxmox-auth-synthetique.log")
    yield "100001", 7, "T1110.001", "pvedaemon", auth, {6}
    yield "100002", 9, "T1078", "pvedaemon", fixture("proxmox-succes-apres-refus.log"), {8}
    yield "100003", 5, "T1136", "web-accesslog", fixture("proxmox-creation-compte.log"), {2}
    yield "100004", 7, "T1098", "web-accesslog", fixture("proxmox-acl.log"), {2, 4}
    yield "100005", 8, "T1490", "json", fixture("proxmox-suppression-snapshot.jsonl"), {1}
    yield "100006", 7, "T1578.001", "json", fixture("snapshot.jsonl"), {1}
    base = dict(pfa_source="garage_s3", pfa_src_ip="192.0.2.30", pfa_method="GET",
                pfa_path="/pfa-lab", pfa_status="403", pfa_list_objects_v2=1)
    read = dict(base, pfa_path="/pfa-lab/document-leurre.txt", pfa_status="200",
                pfa_list_objects_v2=0)
    volume = dict(pfa_source="garage_s3_volume", pfa_src_ip="192.0.2.30",
                  pfa_bucket="pfa-lab", pfa_volume_status="threshold_reached",
                  pfa_volume_bytes=900, pfa_window_seconds=60, pfa_request_count=3)
    for rid, level, technique, events in [
        ("100007", 6, "T1619", [base, dict(base, pfa_status="200"),
                               dict(base, pfa_list_objects_v2=0)]),
        ("100008", 8, "T1530", [read, dict(read, pfa_path="/pfa-lab/document-temoin.txt"),
                               dict(read, pfa_status="403")]),
        ("100009", 7, "T1530", [volume, dict(volume, pfa_bucket="hors-test"),
                               dict(volume, pfa_volume_status="below_threshold", pfa_volume_bytes=300)]),
    ]:
        yield rid, level, technique, "json", [json.dumps(e) for e in events], {1}


def field(text, name):
    match = re.search(r"(?m)^\s*" + re.escape(name) + r":\s*'([^\n]*)'\s*$", text)
    return match.group(1) if match else ""


def evaluate(case, output):
    rid, level, technique, decoder, events, positives = case
    blocks = re.split(r"\*\*Phase 1:", output)[1:]
    if len(blocks) != len(events):
        raise ValueError(f"{len(blocks)} événements traités sur {len(events)}")
    results = []
    for i, block in enumerate(blocks, 1):
        phase2 = block.partition("**Phase 2:")[2]
        decoded, _, phase3 = phase2.partition("**Phase 3:")
        actual = field(phase3, "id")
        positive = i in positives
        ok = field(decoded, "name") == decoder
        if positive:
            ok = (ok and actual == rid and field(phase3, "level") == str(level)
                  and technique in re.findall(r"T\d{4}(?:\.\d{3})?", field(phase3, "mitre.id")))
        else:
            ok = ok and actual != rid
        results.append((positive, bool(ok), actual or "aucune"))
    return results


def main():
    passed = 0
    details = []
    print("# Validation synthétique des règles Wazuh\n")
    print(datetime.now(timezone.utc).isoformat(timespec="seconds"))
    print("\n| Règle | Niveau | MITRE | Positifs OK | Témoins OK | Verdict |")
    print("|---|---:|---|---:|---:|---|")
    for case in cases():
        rid, level, technique, decoder, events, positives = case
        cmd = ["sudo", "-n", "/var/ossec/bin/wazuh-logtest"]
        if decoder == "web-accesslog":
            cmd.extend(["-l", "/var/log/pveproxy/access.log"])
        try:
            proc = subprocess.run(cmd, input="\n".join(events) + "\n", text=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=45)
            if proc.returncode or re.search(r"\b(?:ERROR|CRITICAL):", proc.stdout):
                raise ValueError("échec logtest, vérifier sudo et la configuration Wazuh")
            results = evaluate(case, proc.stdout)
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            print(f"| {rid} | {level} | {technique} | — | — | INCOMPLET |")
            details.append(f"- {rid} — {exc}")
            continue
        pos = sum(p and ok for p, ok, _ in results)
        neg = sum(not p and ok for p, ok, _ in results)
        valid = pos + neg == len(events)
        passed += valid
        print(f"| {rid} | {level} | {technique} | {pos}/{len(positives)} | "
              f"{neg}/{len(events)-len(positives)} | {'OK' if valid else 'ÉCART'} |")
        details.append(f"- {rid} — règles observées dans l’ordre des événements : "
                       + ", ".join(rule for _, _, rule in results))
        for i, (_, ok, _) in enumerate(results, 1):
            if not ok:
                details.append(f"  - Événement {i} à revoir (décodeur, règle, niveau ou technique).")
    print(f"\n**{passed}/9 règles conformes sur les séquences testées.**\n")
    print(*details, sep="\n")
    print("\nUn témoin peut déclencher une autre règle. Le test 100009 utilise un résumé déjà calculé.")
    return 0 if passed == 9 else 1


if __name__ == "__main__":
    sys.exit(main())
