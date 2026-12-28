"""PB01 sur le seul compte témoin créé par cet exercice."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import secrets
import socket
import subprocess
import sys

USER = "pfa-pb01@pve"
STATE = Path("/root/.pfa-pb01")
PENDING = Path("/root/.pfa-pb01-restauration")


def pve(*args):
    return subprocess.check_output(["pveum", *args], text=True, timeout=20)


def account():
    users = json.loads(pve("user", "list", "--full", "1", "--output-format", "json"))
    return next((u for u in users if u["userid"] == USER), None)


def verify(label, expected):
    user = account()
    if not user or not STATE.is_file() or user.get("comment") != STATE.read_text():
        raise RuntimeError("Le compte témoin ne correspond pas à cet exercice.")
    enabled = int(user["enable"])
    print(datetime.now(timezone.utc).isoformat(timespec="seconds"), label, USER,
          f"enable={enabled}", flush=True)
    if enabled != expected:
        raise RuntimeError("État inattendu du compte.")


def restore():
    if not PENDING.exists():
        raise RuntimeError("Aucune restauration PB01 en attente.")
    user = account()
    if not user or not STATE.is_file() or user.get("comment") != STATE.read_text():
        raise RuntimeError("Compte non reconnu. Vérifier manuellement.")
    pve("user", "modify", USER, "--enable", "1")
    verify("Restauration", 1)
    PENDING.unlink()


def run(mode):
    if socket.gethostname().split('.')[0] != 'pve-lab':
        raise RuntimeError("Utiliser uniquement pve-lab.")
    if mode == "restaurer":
        return restore()
    if PENDING.exists():
        raise RuntimeError("Une restauration PB01 est en attente.")
    if mode == "preparer" and not STATE.exists():
        if account() is not None:
            raise RuntimeError("Compte déjà existant. Aucune modification.")
        tag = "PFA PB01 " + secrets.token_hex(8)
        pve("user", "add", USER, "--enable", "1", "--comment", tag)
        STATE.write_text(tag)
    verify("Avant", 1)
    if mode != "exercice":
        return
    if input("Désactiver temporairement pfa-pb01@pve ? Saisir PB01 : ") != "PB01":
        print("Annulé.")
        return
    verify("Contrôle", 1)
    PENDING.touch(mode=0o600, exist_ok=False)
    try:
        pve("user", "modify", USER, "--enable", "0")
        verify("Confinement", 0)
    finally:
        restore()
    print("PB01 réussi : 1 / 0 / 1")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["preparer", "exercice", "restaurer"])
    try:
        run(parser.parse_args().mode)
    except (RuntimeError, subprocess.SubprocessError, OSError, ValueError) as err:
        sys.exit(str(err))
