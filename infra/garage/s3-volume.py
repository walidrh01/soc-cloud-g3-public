#!/usr/bin/env python3
"""Résumer les lectures S3 au-dessus du seuil du laboratoire."""

from collections import defaultdict
from datetime import datetime, timedelta, timezone
import fcntl
import json
from pathlib import Path

ACCESS_LOG = Path("/var/log/nginx/pfa-s3.jsonl")
SUMMARY_LOG = Path("/var/log/pfa-s3-volume.jsonl")
WINDOW_SECONDS = 60
THRESHOLD_BYTES = 512
LOOKBACK_SECONDS = 180
GRACE_SECONDS = 5


def json_rows(lines):
    for line in lines:
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict):
            yield row


def volume_summaries(rows, now):
    totals = defaultdict(int)
    counts = defaultdict(int)
    seen_requests = set()
    for row in rows:
        if (
            row.get("pfa_source") != "garage_s3"
            or row.get("pfa_method") != "GET"
            or row.get("pfa_status") not in ("200", "206")
            or not str(row.get("pfa_path", "")).startswith("/pfa-lab/")
            or row.get("pfa_path") == "/pfa-lab/"
        ):
            continue
        try:
            timestamp = datetime.fromisoformat(row["pfa_time"]).astimezone(timezone.utc)
            sent = int(row["pfa_bytes_sent"])
            request_id = row["pfa_request_id"]
            source = row["pfa_src_ip"]
        except (KeyError, TypeError, ValueError):
            continue
        if sent <= 0 or request_id in seen_requests:
            continue
        window = timestamp.replace(second=0, microsecond=0)
        age = (now - window).total_seconds()
        if not WINDOW_SECONDS + GRACE_SECONDS <= age <= LOOKBACK_SECONDS:
            continue
        seen_requests.add(request_id)
        key = (window, source)
        totals[key] += sent
        counts[key] += 1

    for window, source in sorted(totals):
        key = (window, source)
        if totals[key] < THRESHOLD_BYTES:
            continue
        yield {
            "pfa_source": "garage_s3_volume",
            "pfa_volume_status": "threshold_reached",
            "pfa_bucket": "pfa-lab",
            "pfa_src_ip": source,
            "pfa_window_start": window.isoformat(),
            "pfa_window_seconds": WINDOW_SECONDS,
            "pfa_volume_bytes": totals[key],
            "pfa_request_count": counts[key],
            "pfa_volume_id": f"{window.isoformat()}/{source}",
        }


def access_rows():
    for path in (ACCESS_LOG.with_name(ACCESS_LOG.name + ".1"), ACCESS_LOG):
        try:
            with path.open(encoding="utf-8") as journal:
                yield from json_rows(journal)
        except FileNotFoundError:
            if path == ACCESS_LOG:
                raise


def write_summaries(events):
    with SUMMARY_LOG.open("a+", encoding="utf-8") as journal:
        fcntl.flock(journal, fcntl.LOCK_EX)
        journal.seek(0)
        recorded = {row.get("pfa_volume_id") for row in json_rows(journal)}
        count = 0
        for event in events:
            event_id = event["pfa_volume_id"]
            if event_id in recorded:
                continue
            journal.write(json.dumps(event) + "\n")
            recorded.add(event_id)
            count += 1
        return count


if __name__ == "__main__":
    samples = volume_summaries(access_rows(), datetime.now(timezone.utc))
    written = write_summaries(samples)
    if written:
        print(f"Volume S3 : {written} fenêtre(s) au-dessus du seuil.")
