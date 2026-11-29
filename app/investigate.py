"""
Deep Audit & Cross-Table Correlation Engine for NulKast-FW Analytics.
Runs purely in DuckDB over local Parquet files (zero firewall or NUC overhead).

Capabilities:
1. Full 6-point security & anomaly audit (Foreign Geo, High-Upload Ratio with accurate
   per-flow byte deduplication, Rare Ports, Overnight 12a-5a Activity, Suspicious TLDs,
   Filtered High-Entropy Domains).
2. Deep IP Investigator: correlates an IP across flows, ip_enrichment, alerts, AND
   DNS queries within +/- 3s of flow start to uncover which domain/app triggered it.
"""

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

STD_PORTS = (53, 80, 123, 443, 853, 993, 4500, 5223, 5228, 8443, 8444, 8883, 9443, 11095, 51820)
CLOUD_NOISE_SUFFIXES = (
    ".amazonaws.com", ".cloudfront.net", ".run.app", ".akamaiedge.net",
    ".googleapis.com", ".msedge.net", ".tiktokcdn-us.com", ".trafficmanager.net",
    ".fastly.net", ".edgesuite.net", ".azureedge.net", ".1e100.net",
    ".apple.com", ".icloud.com", ".googleusercontent.com",
)


def _pq(name: str) -> str | None:
    if name == "ip_enrichment":
        p = PARQUET_DIR / "ip_enrichment.parquet"
        return str(p) if p.exists() else None
    d = PARQUET_DIR / name
    if d.exists() and any(d.glob("*.parquet")):
        return str(d / "*.parquet")
    return None


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def run_deep_audit(tz_offset_hours: int = -5) -> dict:
    """Run all 6 deep audit checks over the Parquet lake."""
    con = duckdb.connect()
    F = _pq("flows")
    D = _pq("dns")
    A = _pq("alerts")
    E = _pq("ip_enrichment")

    foreign_peers = []
    high_upload = []
    rare_ports = []
    overnight = []
    suspicious_tlds = []
    high_entropy = []
    alert_summary = []

    if F:
        join_e = f"LEFT JOIN read_parquet('{E}') e ON dedup.dst_ip = e.ip" if E else ""
        e_cols = (
            "COALESCE(e.country,'') AS country, COALESCE(e.city,'') AS city, "
            "COALESCE(e.app_label,'') AS app_label, COALESCE(e.org,'') AS org, COALESCE(e.ptr,'') AS ptr"
            if E
            else "'' AS country, '' AS city, '' AS app_label, '' AS org, '' AS ptr"
        )
        # Deduplicate cumulative conntrack snapshots by 5-tuple so byte totals are accurate!
        dedup_cte = f"""
        WITH dedup AS (
            SELECT proto, src_ip, src_port, dst_ip, dst_port,
                   MIN(ts) AS first_ts, MAX(ts) AS last_ts,
                   MAX(bytes_orig) AS tx, MAX(bytes_reply) AS rx
            FROM read_parquet('{F}')
            GROUP BY 1, 2, 3, 4, 5
        )
        """

        # 1. Non-US/CA Foreign Peers
        if E:
            for r in con.execute(
                f"""
                {dedup_cte}
                SELECT dedup.dst_ip, e.country, e.city, e.app_label, e.org, e.ptr,
                       COUNT(*) AS sessions, SUM(dedup.tx) AS total_tx, SUM(dedup.rx) AS total_rx
                FROM dedup
                JOIN read_parquet('{E}') e ON dedup.dst_ip = e.ip
                WHERE e.country NOT IN ('US', 'CA', '')
                GROUP BY 1,2,3,4,5,6
                ORDER BY (total_tx + total_rx) DESC LIMIT 40
                """
            ).fetchall():
                foreign_peers.append({
                    "dst_ip": r[0], "country": r[1], "city": r[2], "app_label": r[3] or r[4],
                    "org": r[4], "ptr": r[5], "sessions": int(r[6]),
                    "bytes_tx": int(r[7]), "bytes_rx": int(r[8]), "bytes_total": int(r[7] + r[8]),
                })

        # 2. High-Upload Ratio (Upload > 2 MB and Upload > 2.5x Download)
        for r in con.execute(
            f"""
            {dedup_cte}
            SELECT dedup.dst_ip, dedup.dst_port, dedup.proto, {e_cols},
                   COUNT(*) AS sessions, SUM(dedup.tx) AS total_tx, SUM(dedup.rx) AS total_rx
            FROM dedup {join_e}
            GROUP BY 1,2,3,4,5,6,7,8
            HAVING SUM(dedup.tx) > 2097152 AND SUM(dedup.tx) > SUM(dedup.rx) * 2.5
            ORDER BY total_tx DESC LIMIT 30
            """
        ).fetchall():
            high_upload.append({
                "dst_ip": r[0], "dst_port": int(r[1]), "port_label": port_label(r[1]),
                "proto": r[2], "country": r[3], "app_label": r[5] or r[6] or "Unenriched",
                "org": r[6], "ptr": r[7], "sessions": int(r[8]),
                "bytes_tx": int(r[9]), "bytes_rx": int(r[10]),
                "ratio": round(r[9] / max(1, r[10]), 1),
            })

        # 3. Rare / Non-Standard Ports
        std_csv = ",".join(str(p) for p in STD_PORTS)
        for r in con.execute(
            f"""
            {dedup_cte}
            SELECT dedup.dst_ip, dedup.dst_port, dedup.proto, {e_cols},
                   COUNT(*) AS sessions, SUM(dedup.tx) AS total_tx, SUM(dedup.rx) AS total_rx
            FROM dedup {join_e}
            WHERE dedup.dst_port NOT IN ({std_csv}) AND dedup.dst_port > 0
            GROUP BY 1,2,3,4,5,6,7,8
            ORDER BY (total_tx + total_rx) DESC LIMIT 40
            """
        ).fetchall():
            rare_ports.append({
                "dst_ip": r[0], "dst_port": int(r[1]), "port_label": port_label(r[1]),
                "proto": r[2], "country": r[3], "app_label": r[5] or r[6] or "Unenriched",
                "org": r[6], "ptr": r[7], "sessions": int(r[8]),
                "bytes_tx": int(r[9]), "bytes_rx": int(r[10]), "bytes_total": int(r[9] + r[10]),
            })

        # 4. Overnight Sleep-Window Activity (12 AM - 5 AM local time)
        tz_sec = int(tz_offset_hours) * 3600
        for r in con.execute(
            f"""
            {dedup_cte}
            SELECT dedup.dst_ip, dedup.dst_port, {e_cols},
                   COUNT(*) AS sessions, SUM(dedup.tx) AS total_tx, SUM(dedup.rx) AS total_rx
            FROM dedup {join_e}
            WHERE EXTRACT(HOUR FROM to_timestamp(dedup.first_ts + {tz_sec}))::INT BETWEEN 0 AND 5
            GROUP BY 1,2,3,4,5,6,7
            HAVING SUM(dedup.tx) > 524288 OR COUNT(*) >= 10
            ORDER BY total_tx DESC LIMIT 30
            """
        ).fetchall():
            overnight.append({
                "dst_ip": r[0], "dst_port": int(r[1]), "port_label": port_label(r[1]),
                "country": r[2], "app_label": r[4] or r[5] or "Unenriched",
                "org": r[5], "sessions": int(r[7]),
                "bytes_tx": int(r[8]), "bytes_rx": int(r[9]),
            })

    if D:
        # 5. Suspicious / Rare TLDs
        for dom, act, cnt in con.execute(
            f"""
            SELECT lower(domain) AS d, MAX(action), COUNT(*)
            FROM read_parquet('{D}')
            WHERE regexp_matches(lower(domain), '\\.(ru|cn|xyz|top|tk|pw|su|buzz|click|vip|icu|cfd|sbs)$')
            GROUP BY 1 ORDER BY 3 DESC LIMIT 30
            """
        ).fetchall():
            suspicious_tlds.append({"domain": dom, "action": act, "queries": int(cnt)})

        # 6. Filtered High-Entropy Domains (excluding cloud CDNs/ELBs)
        rows = con.execute(
            f"SELECT lower(domain), MAX(action), COUNT(*) FROM read_parquet('{D}') GROUP BY 1"
        ).fetchall()
        for dom, act, cnt in rows:
            if any(dom.endswith(s) for s in CLOUD_NOISE_SUFFIXES):
                continue
            parts = [p for p in dom.split(".") if p]
            if len(parts) < 2 or len(parts[0]) < 12 or parts[0].startswith("_"):
                continue
            ent = _entropy(parts[0])
            if ent >= 3.7:
                high_entropy.append({
                    "domain": dom, "entropy": round(ent, 2),
                    "label_len": len(parts[0]), "queries": int(cnt), "action": act,
                })
        high_entropy.sort(key=lambda x: (-x["entropy"], -x["queries"]))
        high_entropy = high_entropy[:30]

    if A:
        for cat, act, ind, cnt in con.execute(
            f"""
            SELECT category, action, indicator, COUNT(*)
            FROM read_parquet('{A}')
            WHERE category != 'dns_bypass'
            GROUP BY 1,2,3 ORDER BY 4 DESC LIMIT 25
            """
        ).fetchall():
            alert_summary.append({"category": cat, "action": act, "indicator": ind, "count": int(cnt)})

    con.close()
    return {
        "summary": {
            "foreign_peers": len(foreign_peers),
            "high_upload": len(high_upload),
            "rare_ports": len(rare_ports),
            "overnight_active": len(overnight),
            "suspicious_tlds": len(suspicious_tlds),
            "high_entropy_domains": len(high_entropy),
            "ids_alerts": sum(a["count"] for a in alert_summary),
        },
        "foreign_peers": foreign_peers,
        "high_upload": high_upload,
        "rare_ports": rare_ports,
        "overnight": overnight,
        "suspicious_tlds": suspicious_tlds,
        "high_entropy": high_entropy,
        "alert_summary": alert_summary,
    }


def investigate_ip(ip: str) -> dict:
    """Deep single-IP investigation: enrichment + deduplicated sessions + +/-3s DNS correlation + alerts."""
    ip = ip.strip()
    con = duckdb.connect()
    F = _pq("flows")
    D = _pq("dns")
    A = _pq("alerts")
    E = _pq("ip_enrichment")

    enrichment = {}
    if E:
        row = con.execute(
            f"SELECT country, city, isp, org, asn, ptr, app_label, hosting, proxy FROM read_parquet('{E}') WHERE ip = ?",
            [ip],
        ).fetchone()
        if row:
            enrichment = {
                "country": row[0], "city": row[1], "isp": row[2], "org": row[3],
                "asn": row[4], "ptr": row[5], "app_label": row[6],
                "hosting": bool(row[7]), "proxy": bool(row[8]),
            }

    ports = []
    correlated_dns = []
    alerts = []
    total_sessions = 0
    total_tx = 0
    total_rx = 0

    if F:
        p_rows = con.execute(
            f"""
            WITH dedup AS (
                SELECT proto, src_ip, src_port, dst_ip, dst_port,
                       MIN(ts) AS first_ts, MAX(ts) AS last_ts,
                       MAX(bytes_orig) AS tx, MAX(bytes_reply) AS rx
                FROM read_parquet('{F}')
                WHERE dst_ip = ? OR src_ip = ?
                GROUP BY 1,2,3,4,5
            )
            SELECT proto, dst_port, COUNT(*) AS sessions,
                   SUM(tx) AS total_tx, SUM(rx) AS total_rx, MIN(first_ts), MAX(last_ts)
            FROM dedup
            GROUP BY 1, 2
            ORDER BY (total_tx + total_rx) DESC
            """,
            [ip, ip],
        ).fetchall()
        for proto, dp, sess, tx, rx, fts, lts in p_rows:
            total_sessions += int(sess)
            total_tx += int(tx)
            total_rx += int(rx)
            ports.append({
                "proto": proto, "dst_port": int(dp), "port_label": port_label(dp),
                "sessions": int(sess), "bytes_tx": int(tx), "bytes_rx": int(rx),
                "first_ts": int(fts), "last_ts": int(lts),
            })

        # Correlate DNS queries within +/- 3 seconds of new flow timestamps to this IP
        if D and total_sessions > 0:
            c_rows = con.execute(
                f"""
                WITH flow_starts AS (
                    SELECT DISTINCT MIN(ts) AS fts
                    FROM read_parquet('{F}')
                    WHERE dst_ip = ?
                    GROUP BY proto, src_ip, src_port, dst_port
                    LIMIT 200
                )
                SELECT lower(d.domain) AS dom, MAX(d.action) AS act, COUNT(*) AS co_occurrences
                FROM flow_starts fs
                JOIN read_parquet('{D}') d ON d.ts BETWEEN fs.fts - 3 AND fs.fts + 1
                GROUP BY 1
                ORDER BY 3 DESC
                LIMIT 20
                """,
                [ip],
            ).fetchall()
            for dom, act, cnt in c_rows:
                correlated_dns.append({"domain": dom, "action": act, "co_occurrences": int(cnt)})

    if A:
        for ts, cat, act, dp, ind, det in con.execute(
            f"""
            SELECT ts, category, action, dst_port, indicator, detail
            FROM read_parquet('{A}')
            WHERE dst_ip = ? OR src_ip = ?
            ORDER BY ts DESC LIMIT 25
            """,
            [ip, ip],
        ).fetchall():
            alerts.append({
                "ts": int(ts), "category": cat, "action": act,
                "dst_port": int(dp), "indicator": ind, "detail": det,
            })

    con.close()
    return {
        "ip": ip,
        "enrichment": enrichment,
        "totals": {"sessions": total_sessions, "bytes_tx": total_tx, "bytes_rx": total_rx},
        "ports": ports,
        "correlated_dns": correlated_dns,
        "alerts": alerts,
    }


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "--ip":
        print(json.dumps(investigate_ip(sys.argv[2]), indent=2))
    else:
        res = run_deep_audit()
        print("=== NULKAST-FW DEEP AUDIT SUMMARY ===")
        print(json.dumps(res["summary"], indent=2))
        if res["foreign_peers"]:
            print("\nForeign Peers:", [(p["dst_ip"], p["country"], p["app_label"], p["sessions"]) for p in res["foreign_peers"][:8]])
        if res["suspicious_tlds"]:
            print("Suspicious TLDs:", res["suspicious_tlds"][:8])
        if res["high_upload"]:
            print("Top High-Upload:", [(p["dst_ip"], p["app_label"], round(p["bytes_tx"]/1048576,1), "MB tx") for p in res["high_upload"][:6]])
