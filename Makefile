-include .env
export

SIPHON_SSH_HOST ?= user@nas.local
SIPHON_SSH_PORT ?= 22
SIPHON_REMOTE_DIR ?= /mnt/storage/analytics/nulkast-fw/

.PHONY: build up down sync sync-nuc report logs

build:
	docker compose build

up:
	mkdir -p data/raw data/parquet
	docker compose up -d --build

down:
	docker compose down

# Pull compressed chunks from your NAS/NUC siphon into ./data/raw and compact to Parquet
sync-nuc:
	mkdir -p data/raw data/parquet
	rsync -az -e "ssh -p $(SIPHON_SSH_PORT) -o BatchMode=yes" $(SIPHON_SSH_HOST):$(SIPHON_REMOTE_DIR) data/raw/
	docker compose exec -T analytics python3 -m app.sync --compact-only

# Pull directly from nulkast-fw API into ./data/parquet
sync:
	docker compose exec -T analytics python3 -m app.sync

report:
	docker compose exec -T analytics python3 -m app.analytics --cli

audit:
	docker compose exec -T analytics python3 -m app.investigate

investigate-ip:
	docker compose exec -T analytics python3 -m app.investigate --ip $(IP)

logs:
	docker compose logs -f
