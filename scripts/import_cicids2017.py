import argparse
import csv
import os
import sys
import time
from pathlib import Path
from datetime import datetime
import httpx

FOLDER = Path(r"dataset/GeneratedLabelledFlows/TrafficLabelling")

FILES = [
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
    "Friday-WorkingHours-Morning.pcap_ISCX.csv",
    "Monday-WorkingHours.pcap_ISCX.csv",
    "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
]

def parse_timestamp(value):
    for fmt in ("%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M"):
        try:
            return datetime.strptime(value.strip(), fmt).isoformat()
        except ValueError:
            pass
    raise ValueError(f"Invalid timestamp: {value}")

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--batch-size", type=int, default=500)
    p.add_argument("--max-rows", type=int, default=0)
    p.add_argument("--url", default="http://127.0.0.1:8000")
    p.add_argument("--username", default="analyst")
    args = p.parse_args()
    if args.url not in {"http://127.0.0.1:8000", "http://localhost:8000"}:
        p.error("Use the local Norvex API")
    if not 1 <= args.batch_size <= 5000:
        p.error("Batch size must be between 1 and 5000")

    if args.max_rows < 0:
        p.error("Row limit cannot be negative")
    with httpx.Client(trust_env=False, follow_redirects=False) as session:
        run(args, session)


def run(args, session):

    if not args.dry_run:
        from getpass import getpass
        password = os.getenv("NORVEX_ADMIN_PASSWORD") or getpass("Local admin password: ")
        if not password:
            sys.exit("Set NORVEX_ADMIN_PASSWORD first.")
        response = session.post(
            args.url + "/api/auth/login",
            json={"username": args.username, "password": password},
            timeout=30
        )
        response.raise_for_status()
        session.headers["Authorization"] = (
            "Bearer " + response.json()["access_token"]
        )

    total = 0
    started = time.time()

    for filename in FILES:
        path = FOLDER / filename
        if not path.exists():
            sys.exit(f"Missing dataset: {path}")

        print(f"\nProcessing: {filename}", flush=True)
        batch = []
        file_count = 0
        encoding = "cp1252" if "WebAttacks" in filename else "utf-8-sig"
        with path.open("r", encoding=encoding, newline="") as f:
            reader = csv.DictReader(f)
            for original in reader:
                if not original or not any(
                    str(v).strip() for v in original.values() if v is not None
                ):
                    continue

                row = {
                    str(k).strip(): v.strip() if isinstance(v, str) else v
                    for k, v in original.items() if k is not None
                }

                lower = {
                    k.lower().replace(" ", "_"): v
                    for k, v in row.items()
                }

                label = lower.get("label", "").strip()
                if label.upper() == "BENIGN":
                    continue
                timestamp = lower.get("timestamp")
                if not timestamp:
                    raise ValueError(f"Missing timestamp in {filename}")
                row["timestamp"] = parse_timestamp(timestamp)

                record = {
                    **row,
                    "source_dataset": filename,
                    "event_type": "network_flow",
                    "synthetic": False,
                }

                batch.append(record)
                file_count += 1

                if len(batch) >= args.batch_size:
                    if not args.dry_run:
                        result = session.post(
                            args.url + "/api/ingest/json",
                            json={"events": batch},
                            timeout=600
                        )
                        result.raise_for_status()
                        data = result.json()
                        print(
                            f"  Inserted: {data['ingested']:,} | "
                            f"Duplicates: {data['duplicates_skipped']:,}",
                            flush=True
                        )
                    batch.clear()

                if args.max_rows and file_count >= args.max_rows:
                    break

            if batch and not args.dry_run:
                result = session.post(
                    args.url + "/api/ingest/json",
                    json={"events": batch},
                    timeout=600
                )
                result.raise_for_status()
                data = result.json()
                print(
                    f"  Inserted: {data['ingested']:,} | "
                    f"Duplicates: {data['duplicates_skipped']:,}",
                    flush=True
                )

        total += file_count
        print(f"  File records processed: {file_count:,}", flush=True)

    print(f"\nTotal records processed: {total:,}")
    print(f"Elapsed: {time.time()-started:.1f} seconds")
    print("Mode:", "DRY RUN" if args.dry_run else "IMPORT")

if __name__ == "__main__":
    main()
