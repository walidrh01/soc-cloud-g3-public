#!/usr/bin/env python3
"""Créer et lire des objets fictifs sur le bucket Garage du laboratoire."""

import argparse
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import time

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

GARAGE = "/usr/local/bin/garage"
BUCKET = "pfa-lab"
CERTIFICATE = "/etc/nginx/pfa-s3-tls/garage-s3.crt"
ENDPOINT = "https://198.51.100.130:8443"
CREDENTIALS_DIR = Path("/etc/pfa-garage-demo")
OBJECTS = {
    "document-leurre.txt": b"Document fictif du laboratoire G3.\n",
    "document-temoin.txt": b"Fichier temoin pour verifier la regle Wazuh.\n",
}
VOLUME_OBJECT = "document-volume.bin"
VOLUME_CONTENT = b"G" * 300


def credential_file(name):
    return CREDENTIALS_DIR / f"{name}.json"


def ensure_key(name, permission):
    path = credential_file(name)
    if not path.exists():
        output = subprocess.run([GARAGE, "key", "create", name], check=True,
                                stdout=subprocess.PIPE, text=True).stdout
        fields = dict(line.split(": ", 1) for line in output.splitlines() if ": " in line)
        credentials = {"access_key": fields["Key ID"].strip(), "secret_key": fields["Secret key"].strip()}
        with path.open("x", encoding="utf-8") as target:
            json.dump(credentials, target)

    key_id = json.loads(path.read_text(encoding="utf-8"))["access_key"]
    subprocess.run([GARAGE, "bucket", "allow", f"--{permission}", BUCKET, "--key", key_id],
                   check=True, stdout=subprocess.DEVNULL)


def s3_client(name):
    credentials = json.loads(credential_file(name).read_text(encoding="utf-8"))
    return boto3.client(
        "s3",
        endpoint_url=ENDPOINT,
        verify=CERTIFICATE,
        aws_access_key_id=credentials["access_key"],
        aws_secret_access_key=credentials["secret_key"],
        config=Config(region_name="garage", signature_version="s3v4", s3={"addressing_style": "path"}),
    )


def prepare_objects():
    CREDENTIALS_DIR.mkdir(mode=0o700, exist_ok=True)
    with (CREDENTIALS_DIR / ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        ensure_key("pfa-writer", "write")
        ensure_key("pfa-reader", "read")

    writer = s3_client("pfa-writer")
    for name, content in OBJECTS.items():
        response = writer.put_object(Bucket=BUCKET, Key=name, Body=content)
        print(f"PUT {name} HTTP {response['ResponseMetadata']['HTTPStatusCode']}")


def read_objects():
    reader = s3_client("pfa-reader")
    for name, content in OBJECTS.items():
        response = reader.get_object(Bucket=BUCKET, Key=name)
        with response["Body"] as body:
            if body.read() != content:
                raise RuntimeError(f"Contenu inattendu pour {name}.")
        print(f"GET {name} HTTP {response['ResponseMetadata']['HTTPStatusCode']}")


def test_volume(read_count):
    writer = s3_client("pfa-writer")
    writer.put_object(Bucket=BUCKET, Key=VOLUME_OBJECT, Body=VOLUME_CONTENT)
    reader = s3_client("pfa-reader")
    second = time.localtime().tm_sec
    if second >= 50:
        time.sleep(61 - second)
    for _ in range(read_count):
        response = reader.get_object(Bucket=BUCKET, Key=VOLUME_OBJECT)
        with response["Body"] as body:
            payload = body.read()
        if payload != VOLUME_CONTENT:
            raise RuntimeError("Contenu inattendu pour le test de volume.")
        print(f"GET {VOLUME_OBJECT} HTTP {response['ResponseMetadata']['HTTPStatusCode']}, {len(payload)} octets")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("prepare", "read", "volume-temoin", "volume-eleve"))
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("Exécuter avec sudo sur la VM data.")
    os.umask(0o077)

    try:
        if args.operation == "prepare":
            prepare_objects()
        elif args.operation == "read":
            read_objects()
        else:
            test_volume(1 if args.operation == "volume-temoin" else 2)
    except ClientError as error:
        status = error.response["ResponseMetadata"]["HTTPStatusCode"]
        code = error.response["Error"]["Code"]
        print(f"Garage a répondu HTTP {status} ({code}).", file=sys.stderr)
        return 1
    except (OSError, subprocess.CalledProcessError, KeyError, BotoCoreError, RuntimeError) as error:
        print(f"Test S3 : {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
