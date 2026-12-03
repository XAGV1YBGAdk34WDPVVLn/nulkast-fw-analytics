"""SQLite WAL persistence & DuckDB overnight stop-time analyzer for pinned devices."""

import datetime
import json
import os
import sqlite3
import time
from pathlib import Path
import duckdb

DATA_DIR = Path(os.environ.get("DATA_DIR", "/data"))
PARQUET_DIR = DATA_DIR / "parquet"
DB_PATH = DATA_DIR / "analytics.db"

DEFAULT_PINNED = [
    ("Alien", "alien", "", ""),
    ("iPad", "ipad", "", ""),
]

# Background OS/push/NTP/CDN domains excluded when counting interactive DNS bursts
BACKGROUND_DOMAIN_SUFFIXES = (
    "apple.com",
    "aaplimg.com",
    "icloud.com",
    "apple-dns.net",
    "itunes-apple.com.akadns.net",
    "ls-apple.com.akadns.net",
    "push-apple.com.akadns.net",
    "idms-apple.com.akadns.net",
    "mzstatic.com",
    "akamaiedge.net",
    "akamai.net",
    "akadns.net",
    "resolver.arpa",
    "digicert.com",
    "ocsp",
    "time.cloudflare.com",
    "windowsupdate.com",
    "data.microsoft.com",
)

APP_TAG_RULES = [
    ("TikTok", ("tiktok", "bytedance", "bytewlb")),
    ("Discord", ("discord",)),
    ("Roblox", ("roblox",)),
    ("Fortnite / Epic", ("epicgames",)),
    ("Overwatch / Blizzard", ("blizzard", "blz-contentstack")),
    ("Steam", ("steamserver", "steampowered", "steamcommunity")),
    ("YouTube", ("youtube", "googlevideo", "ytimg")),
    ("Spotify", ("spotify", "scdn.co")),
    ("Medal.tv", ("medal.tv",)),
    ("Instagram / Meta", ("instagram", "facebook", "fbcdn", "whatsapp")),
    ("Netflix", ("netflix", "nflxvideo")),
    ("Xbox / GamePass", ("xboxlive", "gamepass")),
    ("Snapchat", ("snapchat", "sc-gw.com")),
]


def _connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db() -> None:
    conn = _connect()
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS pinned_devices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                label TEXT NOT NULL UNIQUE,
                match_name TEXT NOT NULL,
                ip TEXT NOT NULL DEFAULT '',
                mac TEXT NOT NULL DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS overnight_checks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                night_date TEXT NOT NULL,
                device_label TEXT NOT NULL,
                ip TEXT NOT NULL,
                mac TEXT NOT NULL DEFAULT '',
                tz_offset_hrs INTEGER NOT NULL DEFAULT -5,
                window_start_ts INTEGER NOT NULL,
                window_end_ts INTEGER NOT NULL,
                stopped_at_ts INTEGER,
                stopped_at_local TEXT NOT NULL,
                active_minutes INTEGER NOT NULL DEFAULT 0,
                total_flows INTEGER NOT NULL DEFAULT 0,
                bytes_tx INTEGER NOT NULL DEFAULT 0,
                bytes_rx INTEGER NOT NULL DEFAULT 0,
                top_apps TEXT NOT NULL DEFAULT '',
                sessions_json TEXT NOT NULL DEFAULT '[]',
                checked_at INTEGER NOT NULL,
                UNIQUE(night_date, device_label)
            );

            CREATE INDEX IF NOT EXISTS idx_overnight_night
                ON overnight_checks (night_date DESC, device_label ASC);
            """
        )
        now = int(time.time())
        for label, match_name, ip, mac in DEFAULT_PINNED:
            conn.execute(
                """
                INSERT OR IGNORE INTO pinned_devices (label, match_name, ip, mac, enabled, created_at)
                VALUES (?, ?, ?, ?, 1, ?)
                """,
                (label, match_name, ip, mac, now),
            )
        conn.commit()
    finally:
        conn.close()


def get_pinned_devices() -> list[dict]:
    init_db()
    conn = _connect()
    try:
        rows = conn.execute(
            "SELECT id, label, match_name, ip, mac, enabled, created_at "
            "FROM pinned_devices WHERE enabled = 1 ORDER BY id ASC"
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def _resolve_device_ip_mac(con: duckdb.DuckDBPyConnection, dev: dict) -> tuple[str, str]:
    dev_pq = PARQUET_DIR / "devices.parquet"
    if dev_pq.exists():
        pat = f"%{dev['match_name'].lower()}%"
        row = con.execute(
            f"""
            SELECT ip, mac
            FROM read_parquet('{dev_pq}')
            WHERE lower(COALESCE(alias, '')) LIKE ? OR lower(COALESCE(hostname, '')) LIKE ?
            ORDER BY last_seen DESC
            LIMIT 1
            """,
            [pat, pat],
        ).fetchone()
        if row and row[0]:
            return str(row[0]), str(row[1] or "")
    return str(dev.get("ip") or ""), str(dev.get("mac") or "")


def _is_background_domain(dom: str) -> bool:
    d = (dom or "").lower().rstrip(".")
    return any(d == s or d.endswith("." + s) or s in d for s in BACKGROUND_DOMAIN_SUFFIXES)


def _fmt_time(ts: int, tz: datetime.timezone) -> str:
    return datetime.datetime.fromtimestamp(ts, tz).strftime("%I:%M %p").lstrip("0")


def _fmt_time_with_date(ts: int, tz: datetime.timezone) -> str:
    dt = datetime.datetime.fromtimestamp(ts, tz)
    t = dt.strftime("%I:%M %p").lstrip("0")
    return f"{t} ({dt.strftime('%b %d')})"


def default_last_night_date(tz_offset_hrs: int = -5) -> str:
    tz = datetime.timezone(datetime.timedelta(hours=tz_offset_hrs))
    now_local = datetime.datetime.now(tz)
    # Before 6 PM local, "last night" is yesterday evening -> this morning.
    # After 6 PM local, "last night" is still yesterday evening -> this morning.
    last_night = now_local.date() - datetime.timedelta(days=1)
    return last_night.isoformat()


def _detect_top_apps(domains_counts: list[tuple[str, int]], udp_stream_mb: float) -> str:
    scores: dict[str, int] = {}
    for dom, cnt in domains_counts:
        dl = (dom or "").lower()
        for app_name, needles in APP_TAG_RULES:
            if any(n in dl for n in needles):
                scores[app_name] = scores.get(app_name, 0) + int(cnt)
                break
    ranked = [k for k, _ in sorted(scores.items(), key=lambda kv: -kv[1])[:5]]
    if udp_stream_mb >= 200.0:
        stream_tag = f"UDP Stream ({udp_stream_mb / 1024:.1f} GB)" if udp_stream_mb >= 1024 else f"UDP Stream ({udp_stream_mb:.0f} MB)"
        if stream_tag not in ranked:
            ranked.insert(0, stream_tag)
    return ", ".join(ranked) if ranked else "Background / Other"


def analyze_device_overnight(
    con: duckdb.DuckDBPyConnection,
    label: str,
    ip: str,
    mac: str,
    night_date: str,
    tz_offset_hrs: int = -5,
) -> dict:
    tz = datetime.timezone(datetime.timedelta(hours=tz_offset_hrs))
    d = datetime.date.fromisoformat(night_date)
    start_dt = datetime.datetime(d.year, d.month, d.day, 18, 0, 0, tzinfo=tz)
    end_dt = start_dt + datetime.timedelta(hours=12)  # 6:00 PM -> 6:00 AM next day
    start_ts = int(start_dt.timestamp())
    end_ts = int(end_dt.timestamp())

    flows_dir = PARQUET_DIR / "flows"
    dns_dir = PARQUET_DIR / "dns"
    has_flows = flows_dir.exists() and any(flows_dir.glob("*.parquet"))
    has_dns = dns_dir.exists() and any(dns_dir.glob("*.parquet"))

    minute_flows: dict[int, dict] = {}
    total_flows = 0
    total_tx = 0
    total_rx = 0
    udp_stream_bytes = 0

    if has_flows and ip:
        flows_pq = str(flows_dir / "*.parquet")
        rows = con.execute(
            f"""
            WITH deltas AS (
                SELECT ts, proto, dst_port,
                       CASE WHEN prev_tx IS NULL OR bytes_orig < prev_tx THEN 1 ELSE 0 END AS is_new,
                       CASE WHEN prev_tx IS NULL OR bytes_orig < prev_tx THEN bytes_orig ELSE bytes_orig - prev_tx END AS d_tx,
                       CASE WHEN prev_rx IS NULL OR bytes_reply < prev_rx THEN bytes_reply ELSE bytes_reply - prev_rx END AS d_rx
                FROM (
                    SELECT ts, id, proto, src_ip, src_port, dst_ip, dst_port, bytes_orig, bytes_reply,
                           LAG(bytes_orig) OVER (PARTITION BY proto, src_ip, src_port, dst_ip, dst_port ORDER BY ts, id) AS prev_tx,
                           LAG(bytes_reply) OVER (PARTITION BY proto, src_ip, src_port, dst_ip, dst_port ORDER BY ts, id) AS prev_rx
                    FROM read_parquet('{flows_pq}')
                    WHERE src_ip = ?
                )
            )
            SELECT (ts // 60) * 60 AS minute_ts,
                   COALESCE(SUM(is_new), 0) AS new_flows,
                   COALESCE(SUM(d_tx), 0) AS tx,
                   COALESCE(SUM(d_rx), 0) AS rx,
                   MAX(ts) AS last_ts,
                   COALESCE(SUM(CASE WHEN proto = 'udp' AND dst_port >= 10000 THEN d_rx + d_tx ELSE 0 END), 0) AS udp_hi
            FROM deltas
            WHERE ts >= ? AND ts <= ?
            GROUP BY 1
            ORDER BY 1 ASC
            """,
            [ip, start_ts, end_ts],
        ).fetchall()
        for m_ts, nf, tx, rx, l_ts, udp_hi in rows:
            m_ts = int(m_ts)
            nf, tx, rx, l_ts, udp_hi = int(nf), int(tx), int(rx), int(l_ts), int(udp_hi)
            minute_flows[m_ts] = {"flows": nf, "tx": tx, "rx": rx, "last_ts": l_ts}
            total_flows += nf
            total_tx += tx
            total_rx += rx
            udp_stream_bytes += udp_hi

    minute_interactive_dns: dict[int, int] = {}
    domains_counts: list[tuple[str, int]] = []
    if has_dns and ip:
        dns_pq = str(dns_dir / "*.parquet")
        drows = con.execute(
            f"""
            SELECT (ts // 60) * 60 AS minute_ts, lower(domain) AS dom, COUNT(*) AS cnt
            FROM read_parquet('{dns_pq}')
            WHERE client_ip = ? AND ts >= ? AND ts <= ?
            GROUP BY 1, 2
            """,
            [ip, start_ts, end_ts],
        ).fetchall()
        dom_totals: dict[str, int] = {}
        for m_ts, dom, cnt in drows:
            m_ts, cnt = int(m_ts), int(cnt)
            dom_totals[dom] = dom_totals.get(dom, 0) + cnt
            if not _is_background_domain(dom):
                minute_interactive_dns[m_ts] = minute_interactive_dns.get(m_ts, 0) + cnt
        domains_counts = list(dom_totals.items())

    all_minutes = sorted(set(minute_flows.keys()) | set(minute_interactive_dns.keys()))
    active_minutes_list: list[int] = []
    for m_ts in all_minutes:
        mf = minute_flows.get(m_ts, {"flows": 0, "tx": 0, "rx": 0, "last_ts": m_ts})
        bytes_min = mf["tx"] + mf["rx"]
        idns = minute_interactive_dns.get(m_ts, 0)
        # Active human usage threshold:
        # >= 512 KB/min traffic OR >= 25 new flows/min OR >= 10 non-background DNS queries/min
        if bytes_min >= 524_288 or mf["flows"] >= 25 or idns >= 10:
            active_minutes_list.append(m_ts)

    # Group active minutes into contiguous sessions (gap <= 10 min merges into same session)
    sessions = []
    for m_ts in active_minutes_list:
        mf = minute_flows.get(m_ts, {"flows": 0, "tx": 0, "rx": 0, "last_ts": m_ts})
        if not sessions or (m_ts - sessions[-1]["_end_m"]) > 600:
            sessions.append({
                "_start_m": m_ts,
                "_end_m": m_ts,
                "_end_ts": mf["last_ts"],
                "_tx": mf["tx"],
                "_rx": mf["rx"],
                "_mins": 1,
            })
        else:
            s = sessions[-1]
            s["_end_m"] = m_ts
            s["_end_ts"] = max(s["_end_ts"], mf["last_ts"])
            s["_tx"] += mf["tx"]
            s["_rx"] += mf["rx"]
            s["_mins"] += 1

    # Drop tiny background sync blips (< 5 active mins AND < 3 MB total traffic)
    real_sessions = [
        s for s in sessions if s["_mins"] >= 5 or (s["_tx"] + s["_rx"]) >= 3_145_728
    ]
    if not real_sessions and sessions:
        real_sessions = sessions

    formatted_sessions = [
        {
            "start": _fmt_time(s["_start_m"], tz),
            "end": _fmt_time(s["_end_ts"], tz),
            "minutes": s["_mins"],
            "tx_mb": round(s["_tx"] / 1_048_576, 1),
            "rx_mb": round(s["_rx"] / 1_048_576, 1),
        }
        for s in real_sessions
    ]

    if real_sessions:
        stopped_ts = int(real_sessions[-1]["_end_ts"])
        stopped_local = _fmt_time_with_date(stopped_ts, tz)
    else:
        stopped_ts = None
        stopped_local = "No active usage"

    top_apps = _detect_top_apps(domains_counts, udp_stream_bytes / 1_048_576)

    return {
        "night_date": night_date,
        "device_label": label,
        "ip": ip,
        "mac": mac,
        "tz_offset_hrs": tz_offset_hrs,
        "window_start_ts": start_ts,
        "window_end_ts": end_ts,
        "stopped_at_ts": stopped_ts,
        "stopped_at_local": stopped_local,
        "active_minutes": len(active_minutes_list),
        "total_flows": total_flows,
        "bytes_tx": total_tx,
        "bytes_rx": total_rx,
        "top_apps": top_apps,
        "sessions": formatted_sessions,
        "checked_at": int(time.time()),
    }


def run_overnight_check(night_date: str | None = None, tz_offset_hrs: int = -5) -> dict:
    init_db()
    if not night_date:
        night_date = default_last_night_date(tz_offset_hrs)

    pinned = get_pinned_devices()
    con = duckdb.connect()
    results = []
    try:
        conn = _connect()
        try:
            for dev in pinned:
                ip, mac = _resolve_device_ip_mac(con, dev)
                if ip and (ip != dev["ip"] or mac != dev["mac"]):
                    conn.execute(
                        "UPDATE pinned_devices SET ip = ?, mac = ? WHERE id = ?",
                        (ip, mac, dev["id"]),
                    )
                res = analyze_device_overnight(con, dev["label"], ip, mac, night_date, tz_offset_hrs)
                conn.execute(
                    """
                    INSERT INTO overnight_checks (
                        night_date, device_label, ip, mac, tz_offset_hrs,
                        window_start_ts, window_end_ts, stopped_at_ts, stopped_at_local,
                        active_minutes, total_flows, bytes_tx, bytes_rx,
                        top_apps, sessions_json, checked_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(night_date, device_label) DO UPDATE SET
                        ip = excluded.ip,
                        mac = excluded.mac,
                        tz_offset_hrs = excluded.tz_offset_hrs,
                        window_start_ts = excluded.window_start_ts,
                        window_end_ts = excluded.window_end_ts,
                        stopped_at_ts = excluded.stopped_at_ts,
                        stopped_at_local = excluded.stopped_at_local,
                        active_minutes = excluded.active_minutes,
                        total_flows = excluded.total_flows,
                        bytes_tx = excluded.bytes_tx,
                        bytes_rx = excluded.bytes_rx,
                        top_apps = excluded.top_apps,
                        sessions_json = excluded.sessions_json,
                        checked_at = excluded.checked_at
                    """,
                    (
                        res["night_date"],
                        res["device_label"],
                        res["ip"],
                        res["mac"],
                        res["tz_offset_hrs"],
                        res["window_start_ts"],
                        res["window_end_ts"],
                        res["stopped_at_ts"],
                        res["stopped_at_local"],
                        res["active_minutes"],
                        res["total_flows"],
                        res["bytes_tx"],
                        res["bytes_rx"],
                        res["top_apps"],
                        json.dumps(res["sessions"]),
                        res["checked_at"],
                    ),
                )
                results.append(res)
            conn.commit()
        finally:
            conn.close()
    finally:
        con.close()

    return {
        "night_date": night_date,
        "db_path": str(DB_PATH),
        "checked": results,
        "history": get_overnight_history(limit=365)["history"],
    }


def backfill_overnight_checks(tz_offset_hrs: int = -5) -> dict:
    """Scan all available Parquet flow logs and persist every night that has data for any pinned device."""
    init_db()
    pinned = get_pinned_devices()
    flows_dir = PARQUET_DIR / "flows"
    if not flows_dir.exists() or not any(flows_dir.glob("*.parquet")):
        return {"nights_checked": [], "db_path": str(DB_PATH), "history": get_overnight_history(limit=365)["history"]}

    con = duckdb.connect()
    try:
        ips = []
        for dev in pinned:
            ip, _ = _resolve_device_ip_mac(con, dev)
            if ip:
                ips.append(ip)
        if not ips:
            return {"nights_checked": [], "db_path": str(DB_PATH), "history": get_overnight_history(limit=365)["history"]}

        flows_pq = str(flows_dir / "*.parquet")
        tz_secs = tz_offset_hrs * 3600
        # Shift by tz_offset and subtract 6 hours so 6:00 PM -> 5:59 AM maps to the evening's night_date
        placeholders = ",".join(["?"] * len(ips))
        rows = con.execute(
            f"""
            SELECT DISTINCT strftime(to_timestamp(ts + ({tz_secs}) - 21600), '%Y-%m-%d') AS night_date
            FROM read_parquet('{flows_pq}')
            WHERE src_ip IN ({placeholders})
            ORDER BY 1 ASC
            """,
            ips,
        ).fetchall()
    finally:
        con.close()

    tz = datetime.timezone(datetime.timedelta(hours=tz_offset_hrs))
    today_local = datetime.datetime.now(tz).date().isoformat()
    # Only backfill completed nights (night_date < today_local)
    nights = [r[0] for r in rows if r[0] and r[0] < today_local]
    all_checked = []
    for nd in nights:
        res = run_overnight_check(night_date=nd, tz_offset_hrs=tz_offset_hrs)
        all_checked.extend(res["checked"])

    hist = get_overnight_history(limit=365)
    return {
        "nights_checked": nights,
        "db_path": str(DB_PATH),
        "checked": hist["latest"],
        "history": hist["history"],
    }


def get_overnight_history(limit: int = 60) -> dict:
    init_db()
    conn = _connect()
    try:
        pinned = [
            dict(r)
            for r in conn.execute(
                "SELECT id, label, match_name, ip, mac, enabled FROM pinned_devices WHERE enabled = 1 ORDER BY id ASC"
            ).fetchall()
        ]
        rows = conn.execute(
            """
            SELECT id, night_date, device_label, ip, mac, tz_offset_hrs,
                   window_start_ts, window_end_ts, stopped_at_ts, stopped_at_local,
                   active_minutes, total_flows, bytes_tx, bytes_rx,
                   top_apps, sessions_json, checked_at
            FROM overnight_checks
            ORDER BY night_date DESC, device_label ASC
            LIMIT ?
            """,
            (int(limit),),
        ).fetchall()
        history = []
        for r in rows:
            item = dict(r)
            try:
                item["sessions"] = json.loads(item.pop("sessions_json") or "[]")
            except Exception:
                item["sessions"] = []
            history.append(item)
        latest_night = history[0]["night_date"] if history else None
        latest = [h for h in history if h["night_date"] == latest_night] if latest_night else []
        return {
            "db_path": str(DB_PATH),
            "default_night_date": default_last_night_date(),
            "pinned": pinned,
            "latest_night": latest_night,
            "latest": latest,
            "history": history,
        }
    finally:
        conn.close()
