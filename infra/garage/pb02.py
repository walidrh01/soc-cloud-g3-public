"""PB02 : exercice local sur la clé de démonstration du ticket INC-0002."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import sys
import time

GARAGE = "/usr/local/bin/garage"
BUCKET = "pfa-lab"
OBJECT = "document-temoin.txt"
READER = Path("/etc/pfa-garage-demo/pfa-reader.json")
MARKER = READER.with_name(".pb02-INC-0002")


def log(message):
    print(datetime.now(timezone.utc).isoformat(timespec="seconds"), "INC-0002", message, flush=True)


def client():
    import boto3
    from botocore.config import Config
    config = json.loads(READER.read_text())
    return boto3.client("s3", endpoint_url="https://198.51.100.130:8443",
                        verify="/etc/nginx/pfa-s3-tls/garage-s3.crt",
                        aws_access_key_id=config["access_key"],
                        aws_secret_access_key=config["secret_key"],
                        config=Config(region_name="garage", signature_version="s3v4",
                                      s3={"addressing_style": "path"}, connect_timeout=4,
                                      read_timeout=5, retries={"max_attempts": 0}))


def probe(s3):
    from botocore.exceptions import ClientError
    try:
        result = s3.get_object(Bucket=BUCKET, Key=OBJECT)
    except ClientError as exc:
        if exc.response["ResponseMetadata"]["HTTPStatusCode"] == 403 and exc.response["Error"]["Code"] == "AccessDenied":
            return 403
        raise
    with result["Body"] as body:
        if body.read(128) != b"Fichier temoin pour verifier la regle Wazuh.\n":
            raise RuntimeError("Contenu témoin inattendu")
    return result["ResponseMetadata"]["HTTPStatusCode"]


def check(s3, phase, expected):
    for attempt in range(5):
        if attempt:
            time.sleep(1)
        actual = probe(s3)
        log(f"{phase} | GET /{BUCKET}/{OBJECT} | HTTP {actual}")
        if actual == expected:
            return
        if phase == "Avant":
            break
    raise RuntimeError(f"{phase} : HTTP {expected} attendu")


def permission(operation):
    key_id = json.loads(READER.read_text())["access_key"]
    subprocess.run([GARAGE, "bucket", operation, "--read", BUCKET, "--key", key_id],
                   check=True, timeout=15, stdout=subprocess.DEVNULL)


def restore(s3):
    if not MARKER.is_file():
        raise RuntimeError("Aucune restauration PB02 en attente")
    permission("allow")
    check(s3, "Restauration", 200)
    MARKER.unlink()
    log("Lecture rétablie et vérifiée.")


def run(s3, mode):
    if mode == "restaurer":
        restore(s3)
        return
    if MARKER.exists():
        raise RuntimeError("Une restauration est en attente")
    check(s3, "Avant", 200)
    if mode == "verifier":
        return
    for op in ("allow", "deny"):
        help_text = subprocess.check_output([GARAGE,"bucket",op,"--help"],text=True,timeout=10)
        if "--read" not in help_text or "--key" not in help_text:
            raise RuntimeError("Syntaxe Garage incompatible")
    if input("Retirer temporairement la lecture de pfa-reader sur pfa-lab ? Saisir INC-0002 : ") != "INC-0002":
        log("Exercice annulé, aucun droit modifié.")
        return
    MARKER.touch(mode=0o600, exist_ok=False)
    try:
        permission("deny")
        check(s3, "Confinement", 403)
    finally:
        restore(s3)
    log("Test PB02 réussi : 200 / 403 / 200.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("verifier","exercice","restaurer"))
    try:
        mode = parser.parse_args().mode
        run(client(), mode)
    except (Exception, KeyboardInterrupt) as exc:
        log(f"Échec : {exc if isinstance(exc, RuntimeError) else type(exc).__name__}")
        if MARKER.is_file():
            log("Restauration non confirmée. Exécuter sudo python3 ~/pb02.py restaurer")
        sys.exit(1)
