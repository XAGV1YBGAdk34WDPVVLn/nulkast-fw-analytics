"""Incremental sync & Parquet compaction engine for NulKast-FW Analytics."""

import datetime
import gzip
import json
import os
import sys
import urllib.request
from pathlib import Path
import duckdb

DATA_DIR = Path(os.environ.get("DATA_DIR", "/data"))
RAW_DIR = DATA_DIR / "raw"
PARQUET_DIR = DATA_DIR / "parquet"
STATE_FILE = DATA_DIR / "sync_state.json"
API_URL = os.environ.get("NULKAST_FW_API", "http://10.100.0.1:8265")
TABLES = ("flows", "dns", "alerts")


def load_state() -> dict:
    if STATE_FILE.exists():
        try:
            return json.loads(STATE_FILE.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {"flows": 0, "dns": 0, "alerts": 0}


def save_state(state: dict) -> None:
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
    os.replace(tmp, STATE_FILE)


def pull_from_firewall() -> dict:
    state = load_state()
    now_str = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M%S")
    day_str = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
    pulled = {}

    for tbl in TABLES:
        since_id = int(state.get(tbl, 0))
        count_tbl = 0
        while True:
            url = f"{API_URL}/api/v1/export?table={tbl}&since_id={since_id}&limit=10000"
            with urllib.request.urlopen(url, timeout=15) as r:
                data = json.loads(r.read().decode("utf-8"))
            rows = data.get("rows", [])
            if not rows:
                break
            next_id = int(data.get("next_id", since_id))
            out_dir = RAW_DIR / tbl / day_str
            out_dir.mkdir(parents=True, exist_ok=True)
            out_file = out_dir / f"{tbl}-{now_str}-{since_id + 1}-{next_id}.jsonl.gz"
            tmp = out_file.with_suffix(".gz.part")
            with gzip.open(tmp, "wt", encoding="utf-8", compresslevel=6) as gz:
                for row in rows:
                    gz.write(json.dumps(row, separators=(",", ":")) + "\n")
            os.replace(tmp, out_file)
            since_id = next_id
            state[tbl] = since_id
            save_state(state)
            count_tbl += len(rows)
            if len(rows) < 10000:
                break
        pulled[tbl] = count_tbl

    # Pull enriched device inventory snapshot (alias, category, vendor, Wi-Fi band/signal)
    try:
        dev_url = f"{API_URL}/api/v1/export?table=devices"
        with urllib.request.urlopen(dev_url, timeout=15) as r:
            dev_data = json.loads(r.read().decode("utf-8"))
        dev_rows = dev_data.get("rows", [])
        if dev_rows:
            DATA_DIR.mkdir(parents=True, exist_ok=True)
            snap_file = DATA_DIR / "devices_snapshot.json"
            tmp_snap = snap_file.with_suffix(".tmp")
            tmp_snap.write_text(json.dumps(dev_data, indent=2), encoding="utf-8")
            os.replace(tmp_snap, snap_file)
            ndjson_file = DATA_DIR / "devices_snapshot.jsonl"
            with ndjson_file.open("w", encoding="utf-8") as f:
                for row in dev_rows:
                    f.write(json.dumps(row, separators=(",", ":")) + "\n")
            PARQUET_DIR.mkdir(parents=True, exist_ok=True)
            out_pq = PARQUET_DIR / "devices.parquet"
            tmp_pq = PARQUET_DIR / "devices.parquet.tmp"
            con = duckdb.connect()
            con.execute(
                f"COPY (SELECT * FROM read_json_auto('{ndjson_file}', format='newline_delimited')) "
                f"TO '{tmp_pq}' (FORMAT PARQUET, COMPRESSION ZSTD)"
            )
            con.close()
            os.replace(tmp_pq, out_pq)
        pulled["devices"] = len(dev_rows)
    except Exception:
        pulled["devices"] = 0

    return pulled


def compact_raw_to_parquet() -> dict:
    """Convert raw .jsonl.gz batches into deduplicated daily Parquet files via DuckDB."""
    con = duckdb.connect()
    summary = {}
    for tbl in TABLES:
        tbl_raw = RAW_DIR / tbl
        tbl_pq = PARQUET_DIR / tbl
        tbl_pq.mkdir(parents=True, exist_ok=True)
        if not tbl_raw.exists():
            summary[tbl] = 0
            continue
        total_rows = 0
        today_str = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
        for day_dir in sorted(p for p in tbl_raw.iterdir() if p.is_dir()):
            files = sorted(day_dir.glob("*.jsonl.gz"))
            if not files:
                continue
            out_pq = tbl_pq / f"{day_dir.name}.parquet"
            tmp_pq = tbl_pq / f"{day_dir.name}.parquet.tmp"
            glob_pat = str(day_dir / "*.jsonl.gz")
            con.execute(
                f"""
                COPY (
                    SELECT DISTINCT *
                    FROM read_json_auto('{glob_pat}', format='newline_delimited')
                    ORDER BY id ASC
                ) TO '{tmp_pq}' (FORMAT PARQUET, COMPRESSION ZSTD)
                """
            )
            os.replace(tmp_pq, out_pq)
            cnt = con.execute(f"SELECT COUNT(*) FROM read_parquet('{out_pq}')").fetchone()[0]
            total_rows += cnt
            # Prune prior-day raw JSONL once verified in compacted Parquet
            if day_dir.name < today_str and cnt > 0:
                for f in files:
                    try:
                        f.unlink()
                    except OSError:
                        pass
                try:
                    day_dir.rmdir()
                except OSError:
                    pass
        summary[tbl] = total_rows
    con.close()
    return summary


def main() -> int:
    if "--compact-only" not in sys.argv:
        pulled = pull_from_firewall()
        print("Pulled from firewall:", pulled)
    compacted = compact_raw_to_parquet()
    print("Parquet lake row counts:", compacted)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
