"""DuckDB analytical SQL engine over compressed NulKast-FW Parquet + IP Enrichment."""

import json
import math
import os
import sys
from collections import Counter
from pathlib import Path
import duckdb
from app.enrich import port_label

DATA_DIR = Path(os.environ.get("DATA_DIR", "/data"))
PARQUET_DIR = DATA_DIR / "parquet"


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _has_parquet(tbl: str) -> str | None:
    d = PARQUET_DIR / tbl
    if d.exists() and any(d.glob("*.parquet")):
        return str(d / "*.parquet")
    return None


def _enrich_parquet() -> str | None:
    p = PARQUET_DIR / "ip_enrichment.parquet"
    return str(p) if p.exists() else None


def _devices_parquet() -> str | None:
    p = PARQUET_DIR / "devices.parquet"
    return str(p) if p.exists() else None


def _flow_deltas_sql(flows_pq: str) -> str:
    """Convert periodic cumulative conntrack flow snapshots into exact per-snapshot byte deltas
    and unique flow starts, preventing multi-snapshot over-counting while handling port reuse."""
    return f"""
    SELECT ts, proto, src_ip, src_port, dst_ip, dst_port,
           CASE WHEN prev_tx IS NULL OR bytes_orig < prev_tx THEN 1 ELSE 0 END AS is_new_flow,
           CASE WHEN prev_tx IS NULL OR bytes_orig < prev_tx THEN bytes_orig ELSE bytes_orig - prev_tx END AS d_tx,
           CASE WHEN prev_rx IS NULL OR bytes_reply < prev_rx THEN bytes_reply ELSE bytes_reply - prev_rx END AS d_rx
    FROM (
        SELECT ts, id, proto, src_ip, src_port, dst_ip, dst_port, bytes_orig, bytes_reply,
               LAG(bytes_orig) OVER (PARTITION BY proto, src_ip, src_port, dst_ip, dst_port ORDER BY ts, id) AS prev_tx,
               LAG(bytes_reply) OVER (PARTITION BY proto, src_ip, src_port, dst_ip, dst_port ORDER BY ts, id) AS prev_rx
        FROM read_parquet('{flows_pq}')
    )
    """


def run_devices_analytics(limit: int = 100) -> dict:
    """Per-device traffic & DNS breakdown by joining devices.parquet with deduplicated flows/dns Parquet lake."""
    con = duckdb.connect()
    dev_pq = _devices_parquet()
    flows_pq = _has_parquet("flows")
    dns_pq = _has_parquet("dns")
    if not dev_pq:
        con.close()
        return {"devices": [], "count": 0}

    flow_cte = (
        f"SELECT src_ip AS ip, SUM(is_new_flow) AS flow_count, COUNT(DISTINCT dst_ip) AS unique_peers, "
        f"COALESCE(SUM(d_tx), 0) AS flow_tx, COALESCE(SUM(d_rx), 0) AS flow_rx "
        f"FROM ({_flow_deltas_sql(flows_pq)}) GROUP BY 1"
        if flows_pq
        else "SELECT '' AS ip, 0 AS flow_count, 0 AS unique_peers, 0 AS flow_tx, 0 AS flow_rx WHERE 1=0"
    )
    dns_cte = (
        f"SELECT client_ip AS ip, COUNT(*) AS dns_queries, "
        f"SUM(CASE WHEN action = 'sinkholed' OR action = 'blocked' THEN 1 ELSE 0 END) AS dns_blocked "
        f"FROM read_parquet('{dns_pq}') GROUP BY 1"
        if dns_pq
        else "SELECT '' AS ip, 0 AS dns_queries, 0 AS dns_blocked WHERE 1=0"
    )

    sql = f"""
    WITH f AS ({flow_cte}),
         q AS ({dns_cte})
    SELECT d.ip, d.mac,
           COALESCE(NULLIF(d.alias, ''), NULLIF(d.hostname, ''), d.ip) AS display_name,
           COALESCE(d.hostname, '') AS hostname,
           COALESCE(d.alias, '') AS alias,
           COALESCE(d.category, 'other') AS category,
           COALESCE(d.vendor, '') AS vendor,
           COALESCE(d.connection, '') AS connection,
           d.signal_dbm,
           COALESCE(f.flow_count, 0) AS flow_count,
           COALESCE(f.unique_peers, 0) AS unique_peers,
           COALESCE(f.flow_tx, 0) AS flow_tx,
           COALESCE(f.flow_rx, 0) AS flow_rx,
           COALESCE(q.dns_queries, 0) AS dns_queries,
           COALESCE(q.dns_blocked, 0) AS dns_blocked
    FROM read_parquet('{dev_pq}') d
    LEFT JOIN f ON d.ip = f.ip
    LEFT JOIN q ON d.ip = q.ip
    ORDER BY (COALESCE(f.flow_tx, 0) + COALESCE(f.flow_rx, 0)) DESC, COALESCE(q.dns_queries, 0) DESC
    LIMIT {int(limit)}
    """
    rows = con.execute(sql).fetchall()
    con.close()
    out = []
    for (
        ip, mac, display_name, hostname, alias, category, vendor, connection,
        signal_dbm, flow_count, unique_peers, flow_tx, flow_rx, dns_queries, dns_blocked,
    ) in rows:
        out.append({
            "ip": ip,
            "mac": mac,
            "display_name": display_name,
            "hostname": hostname,
            "alias": alias,
            "category": category,
            "vendor": vendor,
            "connection": connection,
            "signal_dbm": int(signal_dbm) if signal_dbm is not None else None,
            "flow_count": int(flow_count),
            "unique_peers": int(unique_peers),
            "bytes_tx": int(flow_tx),
            "bytes_rx": int(flow_rx),
            "bytes_total": int(flow_tx) + int(flow_rx),
            "dns_queries": int(dns_queries),
            "dns_blocked": int(dns_blocked),
        })
    return {"devices": out, "count": len(out)}


def _vendor_case_sql(col: str) -> str:
    return f"""
    CASE
      WHEN {col} LIKE '%microsoft.com' OR {col} LIKE '%msedge.net' OR {col} LIKE '%office365.%' OR {col} LIKE '%windows.com' OR {col} LIKE '%live.com' THEN 'Microsoft'
      WHEN {col} LIKE '%google.com' OR {col} LIKE '%googleapis.com' OR {col} LIKE '%gstatic.com' OR {col} LIKE '%youtube.com' OR {col} LIKE '%googleusercontent.com' THEN 'Google / YouTube'
      WHEN {col} LIKE '%tiktok.com' OR {col} LIKE '%tiktokv.%' OR {col} LIKE '%tiktokcdn%' THEN 'TikTok'
      WHEN {col} LIKE '%apple.com' OR {col} LIKE '%icloud.com' OR {col} LIKE '%mzstatic.com' THEN 'Apple'
      WHEN {col} LIKE '%samsung%' THEN 'Samsung TV & IoT'
      WHEN {col} LIKE '%ring.com' OR {col} LIKE '%ring.amazon.dev' OR {col} LIKE '%amazon.%' OR {col} LIKE '%a2z.com' THEN 'Amazon / Ring'
      WHEN {col} LIKE '%facebook.com' OR {col} LIKE '%instagram.com' OR {col} LIKE '%whatsapp.%' OR {col} LIKE '%fbcdn.net' THEN 'Meta'
      WHEN {col} LIKE '%spotify.com' OR {col} LIKE '%discord%' OR {col} LIKE '%epicgames%' OR {col} LIKE '%medal.tv' THEN 'Gaming & Media'
      WHEN {col} LIKE '%pubmatic%' OR {col} LIKE '%rubiconproject%' OR {col} LIKE '%criteo%' OR {col} LIKE '%adsrvr%' OR {col} LIKE '%outbrain%' OR {col} LIKE '%appsflyer%' OR {col} LIKE '%adjust.%' OR {col} LIKE '%adnxs%' OR {col} LIKE '%scorecardresearch%' OR {col} LIKE '%demdex%' THEN 'Ad-Tech & Trackers'
      ELSE 'Other / Uncategorized'
    END
    """


def run_talkers(limit: int = 250) -> dict:
    con = duckdb.connect()
    flows_pq = _has_parquet("flows")
    enrich_pq = _enrich_parquet()
    if not flows_pq:
        con.close()
        return {"talkers": [], "enriched_ips": 0}

    deltas = _flow_deltas_sql(flows_pq)
    if enrich_pq:
        sql = f"""
        WITH agg AS (
            SELECT dst_ip, dst_port, proto,
                   SUM(is_new_flow) AS flows,
                   COALESCE(SUM(d_tx), 0) AS tx,
                   COALESCE(SUM(d_rx), 0) AS rx
            FROM ({deltas})
            GROUP BY 1, 2, 3
        )
        SELECT a.dst_ip, a.dst_port, a.proto, a.flows, a.tx, a.rx,
               COALESCE(e.country, '') AS country,
               COALESCE(e.city, '') AS city,
               COALESCE(e.org, '') AS org,
               COALESCE(e.asn, '') AS asn,
               COALESCE(e.ptr, '') AS ptr,
               COALESCE(e.app_label, '') AS app_label,
               COALESCE(e.hosting, false) AS hosting,
               COALESCE(e.proxy, false) AS proxy
        FROM agg a
        LEFT JOIN read_parquet('{enrich_pq}') e ON a.dst_ip = e.ip
        ORDER BY (a.tx + a.rx) DESC
        LIMIT {int(limit)}
        """
        rows = con.execute(sql).fetchall()
        enriched_cnt = int(con.execute(f"SELECT COUNT(*) FROM read_parquet('{enrich_pq}')").fetchone()[0])
    else:
        rows = [
            (*r, "", "", "", "", "", "", False, False)
            for r in con.execute(
                f"""
                SELECT dst_ip, dst_port, proto, SUM(is_new_flow) AS flows,
                       COALESCE(SUM(d_tx), 0) AS tx, COALESCE(SUM(d_rx), 0) AS rx
                FROM ({deltas})
                GROUP BY 1, 2, 3
                ORDER BY (tx + rx) DESC
                LIMIT {int(limit)}
                """
            ).fetchall()
        ]
        enriched_cnt = 0

    talkers = []
    for dst_ip, dst_port, proto, flows, tx, rx, cc, city, org, asn, ptr, app_label, hosting, proxy in rows:
        talkers.append({
            "dst_ip": dst_ip,
            "dst_port": int(dst_port),
            "port_label": port_label(dst_port),
            "proto": proto,
            "flows": int(flows),
            "bytes_tx": int(tx),
            "bytes_rx": int(rx),
            "bytes_total": int(tx) + int(rx),
            "country": cc,
            "city": city,
            "org": org,
            "asn": asn,
            "ptr": ptr,
            "app_label": app_label or org or "Unenriched",
            "hosting": bool(hosting),
            "proxy": bool(proxy),
        })
    con.close()
    return {"talkers": talkers, "enriched_ips": enriched_cnt}


def run_overview() -> dict:
    con = duckdb.connect()
    flows_pq = _has_parquet("flows")
    dns_pq = _has_parquet("dns")
    alerts_pq = _has_parquet("alerts")
    enrich_pq = _enrich_parquet()

    kpis = {
        "flows_total": 0,
        "dns_total": 0,
        "dns_sinkholed": 0,
        "alerts_total": 0,
        "bytes_tx": 0,
        "bytes_rx": 0,
        "enriched_ips": 0,
    }
    hourly_heatmap = [{"hour": h, "flows": 0, "tx_mb": 0.0, "rx_mb": 0.0, "dns": 0, "sinkholed": 0} for h in range(24)]
    tracker_hall = []
    vendor_breakdown = []
    country_breakdown = []

    if flows_pq:
        deltas = _flow_deltas_sql(flows_pq)
        r = con.execute(
            f"SELECT COALESCE(SUM(is_new_flow),0), COALESCE(SUM(d_tx),0), COALESCE(SUM(d_rx),0) FROM ({deltas})"
        ).fetchone()
        kpis["flows_total"], kpis["bytes_tx"], kpis["bytes_rx"] = int(r[0]), int(r[1]), int(r[2])

        for h, cnt, tx, rx in con.execute(
            f"""
            SELECT EXTRACT(HOUR FROM to_timestamp(ts))::INT AS hr,
                   COALESCE(SUM(is_new_flow),0), COALESCE(SUM(d_tx),0), COALESCE(SUM(d_rx),0)
            FROM ({deltas})
            GROUP BY 1 ORDER BY 1
            """
        ).fetchall():
            if 0 <= h < 24:
                hourly_heatmap[h]["flows"] = int(cnt)
                hourly_heatmap[h]["tx_mb"] = round(tx / 1_048_576, 2)
                hourly_heatmap[h]["rx_mb"] = round(rx / 1_048_576, 2)

        if enrich_pq:
            kpis["enriched_ips"] = int(con.execute(f"SELECT COUNT(*) FROM read_parquet('{enrich_pq}')").fetchone()[0])
            for cc, ips, flows, tx, rx in con.execute(
                f"""
                SELECT COALESCE(NULLIF(e.country, ''), 'Unknown') AS cc,
                       COUNT(DISTINCT f.dst_ip) AS ips,
                       COALESCE(SUM(f.is_new_flow), 0) AS flows,
                       COALESCE(SUM(f.d_tx), 0) AS tx,
                       COALESCE(SUM(f.d_rx), 0) AS rx
                FROM ({deltas}) f
                LEFT JOIN read_parquet('{enrich_pq}') e ON f.dst_ip = e.ip
                GROUP BY 1
                ORDER BY (tx + rx) DESC
                LIMIT 20
                """
            ).fetchall():
                country_breakdown.append({
                    "country": cc,
                    "unique_ips": int(ips),
                    "flows": int(flows),
                    "bytes_tx": int(tx),
                    "bytes_rx": int(rx),
                    "bytes_total": int(tx) + int(rx),
                })

    if dns_pq:
        r = con.execute(
            f"SELECT COUNT(*), COALESCE(SUM(CASE WHEN action='sinkholed' THEN 1 ELSE 0 END),0) FROM read_parquet('{dns_pq}')"
        ).fetchone()
        kpis["dns_total"], kpis["dns_sinkholed"] = int(r[0]), int(r[1])

        for h, cnt, sink in con.execute(
            f"""
            SELECT EXTRACT(HOUR FROM to_timestamp(ts))::INT AS hr,
                   COUNT(*), COALESCE(SUM(CASE WHEN action='sinkholed' THEN 1 ELSE 0 END),0)
            FROM read_parquet('{dns_pq}')
            GROUP BY 1 ORDER BY 1
            """
        ).fetchall():
            if 0 <= h < 24:
                hourly_heatmap[h]["dns"] = int(cnt)
                hourly_heatmap[h]["sinkholed"] = int(sink)

        for dom, cnt in con.execute(
            f"""
            SELECT lower(domain) AS d, COUNT(*) AS c
            FROM read_parquet('{dns_pq}')
            WHERE action = 'sinkholed'
            GROUP BY 1 ORDER BY 2 DESC LIMIT 25
            """
        ).fetchall():
            tracker_hall.append({"domain": dom, "hits": int(cnt)})

        vendor_sql = _vendor_case_sql("lower(domain)")
        for vendor, total, sink in con.execute(
            f"""
            SELECT {vendor_sql} AS vendor,
                   COUNT(*) AS total,
                   COALESCE(SUM(CASE WHEN action='sinkholed' THEN 1 ELSE 0 END),0) AS sink
            FROM read_parquet('{dns_pq}')
            GROUP BY 1 ORDER BY 2 DESC
            """
        ).fetchall():
            vendor_breakdown.append({"vendor": vendor, "queries": int(total), "sinkholed": int(sink)})

    if alerts_pq:
        kpis["alerts_total"] = int(con.execute(f"SELECT COUNT(*) FROM read_parquet('{alerts_pq}')").fetchone()[0])

    con.close()
    return {
        "kpis": kpis,
        "hourly_heatmap": hourly_heatmap,
        "country_breakdown": country_breakdown,
        "tracker_hall_of_shame": tracker_hall,
        "vendor_breakdown": vendor_breakdown,
    }


def run_beacons_and_dga() -> dict:
    con = duckdb.connect()
    flows_pq = _has_parquet("flows")
    dns_pq = _has_parquet("dns")
    enrich_pq = _enrich_parquet()
    beacons = []
    dga_candidates = []

    if flows_pq:
        join_sql = (
            f"LEFT JOIN read_parquet('{enrich_pq}') e ON s.dst_ip = e.ip"
            if enrich_pq
            else ""
        )
        enr_cols = (
            "COALESCE(e.country,''), COALESCE(e.org,''), COALESCE(e.app_label,''), COALESCE(e.ptr,'')"
            if enrich_pq
            else "'', '', '', ''"
        )
        rows = con.execute(
            f"""
            WITH ordered AS (
                SELECT dst_ip, dst_port, proto, ts,
                       ts - LAG(ts) OVER (PARTITION BY dst_ip, dst_port, proto ORDER BY ts) AS dt
                FROM read_parquet('{flows_pq}')
            ),
            stats AS (
                SELECT dst_ip, dst_port, proto,
                       COUNT(*) AS hits,
                       AVG(dt) AS avg_interval_s,
                       STDDEV_POP(dt) AS stddev_s
                FROM ordered
                WHERE dt IS NOT NULL AND dt >= 5 AND dt <= 3600
                GROUP BY 1, 2, 3
                HAVING COUNT(*) >= 5
            )
            SELECT s.dst_ip, s.dst_port, s.proto, s.hits,
                   ROUND(s.avg_interval_s, 1),
                   ROUND(COALESCE(s.stddev_s, 0) / NULLIF(s.avg_interval_s, 0), 3) AS cv,
                   {enr_cols}
            FROM stats s
            {join_sql}
            WHERE COALESCE(s.stddev_s, 0) / NULLIF(s.avg_interval_s, 0) < 0.45
            ORDER BY cv ASC, s.hits DESC
            LIMIT 40
            """
        ).fetchall()
        for dst_ip, dst_port, proto, hits, avg_s, cv, cc, org, app_label, ptr in rows:
            beacons.append({
                "dst_ip": dst_ip,
                "dst_port": int(dst_port),
                "port_label": port_label(dst_port),
                "proto": proto,
                "hits": int(hits),
                "avg_interval_s": float(avg_s or 0),
                "jitter_cv": float(cv or 0),
                "country": cc,
                "org": org,
                "app_label": app_label or org or "Unenriched",
                "ptr": ptr,
            })

    if dns_pq:
        rows = con.execute(
            f"""
            SELECT lower(domain) AS d, COUNT(*) AS c, MAX(action) AS act
            FROM read_parquet('{dns_pq}')
            GROUP BY 1
            """
        ).fetchall()
        scored = []
        for dom, cnt, act in rows:
            labels = [p for p in dom.split(".") if p]
            if len(labels) < 2:
                continue
            lead = labels[0]
            if len(lead) < 12 or lead.startswith("_"):
                continue
            ent = shannon_entropy(lead)
            if ent >= 3.6:
                scored.append({
                    "domain": dom,
                    "label_len": len(lead),
                    "entropy": round(ent, 2),
                    "queries": int(cnt),
                    "action": act,
                })
        scored.sort(key=lambda x: (-x["entropy"], -x["label_len"]))
        dga_candidates = scored[:40]

    con.close()
    return {"beacons": beacons, "dga_candidates": dga_candidates}


if __name__ == "__main__":
    if "--cli" in sys.argv:
        ov = run_overview()
        bd = run_beacons_and_dga()
        print("=== NULKAST-FW ANALYTICS SUMMARY ===")
        print("KPIs:", json.dumps(ov["kpis"]))
        print("Top Countries:", ov["country_breakdown"][:6])
        print("Top 5 Beacons:", [(b["dst_ip"], b["country"], b["app_label"], b["avg_interval_s"]) for b in bd["beacons"][:5]])
