"""Async Tornado REST API & modular multi-page Web UI for NulKast-FW Analytics."""

import asyncio
import json
import os
from pathlib import Path
import tornado.ioloop
import tornado.web
from app.analytics import run_beacons_and_dga, run_devices_analytics, run_overview, run_talkers
from app.enrich import enrich_missing_ips
from app.investigate import investigate_ip, run_deep_audit
from app.pinned_db import backfill_overnight_checks, get_overnight_history, init_db, run_overnight_check
from app.sync import compact_raw_to_parquet, pull_from_firewall

WEB_DIR = Path(__file__).resolve().parent.parent / "web"
PORT = int(os.environ.get("PORT", "8290"))


class JsonHandler(tornado.web.RequestHandler):
    def set_default_headers(self):
        self.set_header("Content-Type", "application/json; charset=utf-8")

    def write_json(self, obj, status=200):
        self.set_status(status)
        self.write(json.dumps(obj))


class HealthHandler(JsonHandler):
    def get(self):
        self.write_json({"status": "ok", "service": "nulkast-fw-analytics"})


class OverviewApiHandler(JsonHandler):
    async def get(self):
        data = await asyncio.to_thread(run_overview)
        self.write_json(data)


class TalkersApiHandler(JsonHandler):
    async def get(self):
        limit = int(self.get_argument("limit", "250"))
        limit = max(1, min(limit, 1000))
        data = await asyncio.to_thread(run_talkers, limit)
        self.write_json(data)


class BeaconsApiHandler(JsonHandler):
    async def get(self):
        data = await asyncio.to_thread(run_beacons_and_dga)
        self.write_json(data)


class DevicesApiHandler(JsonHandler):
    async def get(self):
        limit = int(self.get_argument("limit", "100"))
        limit = max(1, min(limit, 500))
        data = await asyncio.to_thread(run_devices_analytics, limit)
        self.write_json(data)


class SyncApiHandler(JsonHandler):
    async def post(self):
        try:
            pulled = await asyncio.to_thread(pull_from_firewall)
            compacted = await asyncio.to_thread(compact_raw_to_parquet)
            enriched = await asyncio.to_thread(enrich_missing_ips, 200)
            self.write_json({"ok": True, "pulled": pulled, "parquet_rows": compacted, "enriched": enriched})
        except Exception as e:
            self.write_json({"error": str(e)}, status=500)


class EnrichApiHandler(JsonHandler):
    async def post(self):
        try:
            res = await asyncio.to_thread(enrich_missing_ips, 400)
            self.write_json({"ok": True, **res})
        except Exception as e:
            self.write_json({"error": str(e)}, status=500)


class InvestigateApiHandler(JsonHandler):
    async def get(self):
        tz = int(self.get_argument("tz", "-5"))
        data = await asyncio.to_thread(run_deep_audit, tz)
        self.write_json(data)


class InvestigateIpApiHandler(JsonHandler):
    async def get(self):
        ip = self.get_argument("ip", "").strip()
        if not ip:
            self.write_json({"error": "missing ip query parameter"}, status=400)
            return
        data = await asyncio.to_thread(investigate_ip, ip)
        self.write_json(data)


class PinnedOvernightApiHandler(JsonHandler):
    async def get(self):
        limit = int(self.get_argument("limit", "60"))
        limit = max(1, min(limit, 500))
        data = await asyncio.to_thread(get_overnight_history, limit)
        self.write_json(data)


class PinnedOvernightCheckApiHandler(JsonHandler):
    async def post(self):
        try:
            body = json.loads(self.request.body.decode("utf-8")) if self.request.body else {}
        except Exception:
            body = {}
        night_date = (body.get("night_date") or "").strip() or None
        tz = int(body.get("tz", -5))
        sync_first = bool(body.get("sync_first", False))
        backfill = bool(body.get("backfill", False))
        sync_info = None
        if sync_first:
            try:
                pulled = await asyncio.to_thread(pull_from_firewall)
                compacted = await asyncio.to_thread(compact_raw_to_parquet)
                sync_info = {"pulled": pulled, "compacted": compacted}
            except Exception as e:
                sync_info = {"skipped": str(e)}
        try:
            if backfill:
                data = await asyncio.to_thread(backfill_overnight_checks, tz)
            else:
                data = await asyncio.to_thread(run_overnight_check, night_date, tz)
            self.write_json({"ok": True, "sync": sync_info, **data})
        except Exception as e:
            self.write_json({"error": str(e)}, status=500)


class PageHandler(tornado.web.RequestHandler):
    def initialize(self, filename: str):
        self.filename = filename

    def get(self):
        self.set_header("Content-Type", "text/html; charset=utf-8")
        self.set_header("Cache-Control", "no-cache")
        self.write((WEB_DIR / "pages" / self.filename).read_text(encoding="utf-8"))


def make_app() -> tornado.web.Application:
    return tornado.web.Application(
        [
            (r"/", PageHandler, {"filename": "overview.html"}),
            (r"/devices", PageHandler, {"filename": "devices.html"}),
            (r"/talkers", PageHandler, {"filename": "talkers.html"}),
            (r"/beacons", PageHandler, {"filename": "beacons.html"}),
            (r"/investigate", PageHandler, {"filename": "investigate.html"}),
            (r"/api/v1/health", HealthHandler),
            (r"/api/v1/overview", OverviewApiHandler),
            (r"/api/v1/talkers", TalkersApiHandler),
            (r"/api/v1/beacons", BeaconsApiHandler),
            (r"/api/v1/devices", DevicesApiHandler),
            (r"/api/v1/investigate", InvestigateApiHandler),
            (r"/api/v1/investigate/ip", InvestigateIpApiHandler),
            (r"/api/v1/pinned/overnight", PinnedOvernightApiHandler),
            (r"/api/v1/pinned/overnight/check", PinnedOvernightCheckApiHandler),
            (r"/api/v1/sync", SyncApiHandler),
            (r"/api/v1/enrich", EnrichApiHandler),
            (r"/static/(.*)", tornado.web.StaticFileHandler, {"path": str(WEB_DIR / "static")}),
        ]
    )


def main():
    init_db()
    app = make_app()
    app.listen(PORT, address="0.0.0.0")
    print(f"NulKast-FW Analytics listening on http://0.0.0.0:{PORT}", flush=True)

    sync_interval_secs = int(os.environ.get("SYNC_INTERVAL_SECS", "1800"))
    if sync_interval_secs >= 60:
        async def _auto_sync():
            try:
                pulled = await asyncio.to_thread(pull_from_firewall)
                await asyncio.to_thread(compact_raw_to_parquet)
                await asyncio.to_thread(enrich_missing_ips, 100)
                await asyncio.to_thread(run_overnight_check)
                print(f"[auto-sync] pulled={pulled}", flush=True)
            except Exception as e:
                print(f"[auto-sync] skipped: {e}", flush=True)

        cb = tornado.ioloop.PeriodicCallback(
            lambda: asyncio.ensure_future(_auto_sync()),
            sync_interval_secs * 1000,
        )
        cb.start()

    tornado.ioloop.IOLoop.current().start()


if __name__ == "__main__":
    main()
