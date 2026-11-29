# NulKast-FW Analytics

Offline, Dockerized DuckDB + ZSTD Parquet analytics companion for **NulKast-FW**.

## Features
- **Zero-impact ingestion:** Pulls compressed `.jsonl.gz` chunks from a NAS/NUC siphon (or directly from `nulkast-fw`'s `/api/v1/export`) and compacts them into high-compression ZSTD Parquet.
- **Modular Multi-Page Web UI (`http://localhost:8290`):** Overview & 24h heatmap, Enriched Talkers (GeoIP/ASN/PTR), Beaconing & DGA detector, and 1-click IP Cross-Table Investigator (`±3s` DNS↔Flow correlation).
- **Privacy & Config Separation:** All live data (`data/`), local SSH targets (`.env`), and custom IP/port labels (`data/local_labels.json`) are gitignored.

## Quick Start
```bash
cp .env.example .env
mkdir -p data/raw data/parquet
# Optional: add your private IP/port labels locally
cp config/local_labels.example.json data/local_labels.json

make up
make sync        # or: make sync-nuc
```
