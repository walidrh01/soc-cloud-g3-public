#!/usr/bin/env python3
"""Collect successful Proxmox snapshot tasks into the Wazuh JSONL input."""

import argparse
from datetime import datetime, timezone
import fcntl
from http.client import HTTPSConnection, HTTPException
import json
from pathlib import Path
import ssl
import sys
from urllib.parse import quote, urlencode


SNAPSHOT_TYPES = ("qmsnapshot", "qmdelsnapshot")


def read_tasks(host, node, vm_id, ca_file, token, task_type):
    query = urlencode({"vmid": vm_id, "typefilter": task_type, "source": "all",
                       "statusfilter": "ok", "limit": 100})
    endpoint = f"/api2/json/nodes/{quote(node, safe='')}/tasks?{query}"
    connection = HTTPSConnection(host, 8006, timeout=10,
                                 context=ssl.create_default_context(cafile=ca_file))
    try:
        connection.request("GET", endpoint, headers={"Authorization": f"PVEAPIToken={token}"})
        with connection.getresponse() as response:
            if response.status != 200:
                raise RuntimeError(f"API Proxmox : HTTP {response.status} {response.reason}")
            return json.load(response)["data"]
    finally:
        connection.close()


def snapshot_events(tasks):
    completed = [
        task for task in tasks
        if task.get("type") in SNAPSHOT_TYPES and task.get("status") == "OK" and task.get("endtime")
    ]
    for task in sorted(completed, key=lambda item: int(item["endtime"])):
        actor = task["user"]
        if task.get("tokenid"):
            actor += "!" + task["tokenid"]
        yield {
            "pfa_source": "proxmox_task",
            "pfa_action": task["type"],
            "pfa_result": task["status"],
            "pfa_vm_id": str(task["id"]),
            "pfa_actor": actor,
            "pfa_ended_at": datetime.fromtimestamp(int(task["endtime"]), timezone.utc).isoformat(),
            "pfa_task_id": task["upid"],
            "pfa_origin": "lab",
            "pfa_transport": "proxmox_api",
        }


def append_new_events(output_path, events):
    with output_path.open("a+", encoding="utf-8") as output:
        fcntl.flock(output, fcntl.LOCK_EX)
        output.seek(0)
        seen = set()
        last_line = ""
        for last_line in output:
            try:
                previous = json.loads(last_line)
            except json.JSONDecodeError:
                continue
            if isinstance(previous, dict) and isinstance(previous.get("pfa_task_id"), str):
                seen.add(previous["pfa_task_id"])

        added = 0
        for event in events:
            task_id = event["pfa_task_id"]
            if task_id in seen:
                continue
            if not added and last_line and not last_line.endswith("\n"):
                output.write("\n")
            output.write(json.dumps(event) + "\n")
            seen.add(task_id)
            added += 1
        return added


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="198.51.100.10")
    parser.add_argument("--node", default="pve-lab")
    parser.add_argument("--vm-id", type=int, default=101)
    parser.add_argument("--ca", required=True, type=Path)
    parser.add_argument("--token-file", required=True, type=Path)
    parser.add_argument("--output", type=Path, default=Path("/var/log/pfa-proxmox.jsonl"))
    args = parser.parse_args()

    try:
        token = args.token_file.read_text(encoding="utf-8").strip()
        token_id, separator, secret = token.partition("=")
        if not token_id or not separator or not secret or any(char.isspace() for char in token):
            raise RuntimeError("Le fichier du jeton doit contenir une ligne ID=secret.")
        tasks = []
        for task_type in SNAPSHOT_TYPES:
            tasks.extend(read_tasks(args.host, args.node, args.vm_id, args.ca, token, task_type))
        added = append_new_events(args.output, snapshot_events(tasks))
    except (OSError, HTTPException, RuntimeError, KeyError, ValueError) as error:
        print(f"Collecte Proxmox : {error}", file=sys.stderr)
        return 1
    print(f"Collecte Proxmox : {added} nouvelle(s) tâche(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
