"""
Offline IP & Port enrichment engine for NulKast-FW Analytics.
Runs purely on the workstation Docker container (zero firewall or NUC overhead).
Caches every looked-up IP in /data/enrichment.json and writes /data/parquet/ip_enrichment.parquet
so DuckDB can JOIN flows/beacons directly with Country, City, Org, ISP, ASN, PTR, and App labels.
"""

import json
import os
import time
import urllib.request
from pathlib import Path
import duckdb

DATA_DIR = Path(os.environ.get("DATA_DIR", "/data"))
PARQUET_DIR = DATA_DIR / "parquet"
CACHE_FILE = DATA_DIR / "enrichment.json"

PORT_LABELS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    53: "DNS",
    80: "HTTP",
    123: "NTP",
    443: "HTTPS",
    445: "SMB",
    853: "DNS-over-TLS",
    993: "IMAPS",
    1935: "RTMP",
    3333: "Stratum Miner",
    3389: "RDP",
    4444: "Metasploit/RAT",
    4500: "IPsec / Wi-Fi Calling",
    5223: "Apple Push (APNs)",
    5228: "Google FCM Push",
    5353: "mDNS",
    6667: "IRC",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    8883: "IoT MQTT/TLS",
    9001: "Tor ORPort",
    9999: "IoT / Camera Control",
    11095: "Smart Home / Nest",
    51820: "WireGuard VPN",
}

KNOWN_IPS = {
    "1.1.1.1": "Cloudflare DNS",
    "1.0.0.1": "Cloudflare DNS",
    "9.9.9.9": "Quad9 DNS",
    "8.8.8.8": "Google DNS",
    "8.8.4.4": "Google DNS",
}


def _load_local_overrides() -> None:
    """Optionally load private IP/port labels from DATA_DIR/local_labels.json (gitignored)."""
    p = DATA_DIR / "local_labels.json"
    if not p.exists():
        return
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
        for ip, label in (raw.get("known_ips") or {}).items():
            KNOWN_IPS[str(ip)] = str(label)
        for port, label in (raw.get("port_labels") or {}).items():
            PORT_LABELS[int(port)] = str(label)
    except Exception:
        pass


_load_local_overrides()


def port_label(port: int) -> str:
    return PORT_LABELS.get(int(port), f"port/{port}")


def is_private_ip(ip: str) -> bool:
    parts = ip.split(".")
    if len(parts) != 4:
        return True
    try:
        a, b = int(parts[0]), int(parts[1])
    except ValueError:
        return True
    return (
        a in (10, 127)
        or (a == 172 and 16 <= b <= 31)
        or (a == 192 and b == 168)
        or (a == 169 and b == 254)
        or a >= 224
    )


def infer_app_label(ip: str, org: str, isp: str, ptr: str) -> str:
    if ip in KNOWN_IPS:
        return KNOWN_IPS[ip]
    hay = f"{org} {isp} {ptr}".lower()
    if "apple" in hay:
        return "Apple / iCloud"
    if "google" in hay or "1e100.net" in hay or "googleusercontent" in hay:
        return "Google / YouTube / Nest"
    if "microsoft" in hay or "azure" in hay:
        return "Microsoft / Azure"
    if "cloudflare" in hay:
        return "Cloudflare CDN"
    if "cloudfront" in hay or "amazon" in hay or "amazonaws" in hay:
        return "Amazon / AWS / Ring"
    if "facebook" in hay or "meta" in hay:
        return "Meta / Facebook"
    if "akamai" in hay:
        return "Akamai CDN"
    if "fastly" in hay:
        return "Fastly CDN"
    if "discord" in hay:
        return "Discord"
    if "spotify" in hay:
        return "Spotify"
    if "tiktok" in hay or "bytedance" in hay:
        return "TikTok / ByteDance"
    if "netflix" in hay:
        return "Netflix"
    if "linode" in hay or "digitalocean" in hay or "hetzner" in hay or "ovh" in hay or "vultr" in hay:
        return "Cloud VPS Hosting"
    return org or isp or "Unknown"


def load_cache() -> dict:
    if CACHE_FILE.exists():
        try:
            return json.loads(CACHE_FILE.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {}


def save_cache(cache: dict) -> None:
    CACHE_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = CACHE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(cache, indent=1), encoding="utf-8")
    os.replace(tmp, CACHE_FILE)


def write_enrichment_parquet(cache: dict) -> int:
    PARQUET_DIR.mkdir(parents=True, exist_ok=True)
    out_pq = PARQUET_DIR / "ip_enrichment.parquet"
    tmp_pq = PARQUET_DIR / "ip_enrichment.parquet.tmp"
    rows = []
    for ip, info in cache.items():
        rows.append({
            "ip": ip,
            "country": info.get("country", ""),
            "city": info.get("city", ""),
            "isp": info.get("isp", ""),
            "org": info.get("org", ""),
            "asn": info.get("asn", ""),
            "ptr": info.get("ptr", ""),
            "app_label": info.get("app_label", ""),
            "hosting": bool(info.get("hosting", False)),
            "proxy": bool(info.get("proxy", False)),
        })
    if not rows:
        return 0
    tmp_json = DATA_DIR / ".enrich_rows.jsonl"
    with tmp_json.open("w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    con = duckdb.connect()
    con.execute(
        f"""
        COPY (SELECT * FROM read_json_auto('{tmp_json}', format='newline_delimited'))
        TO '{tmp_pq}' (FORMAT PARQUET, COMPRESSION ZSTD)
        """
    )
    con.close()
    tmp_json.unlink(missing_ok=True)
    os.replace(tmp_pq, out_pq)
    return len(rows)


def batch_lookup_ip_api(ips: list[str]) -> dict:
    """Use ip-api.com batch endpoint (100 IPs per POST) for Country, City, ISP, Org, ASN, PTR, Hosting/Proxy."""
    out = {}
    fields = "status,query,countryCode,city,isp,org,as,reverse,hosting,proxy"
    for i in range(0, len(ips), 100):
        chunk = ips[i : i + 100]
        payload = json.dumps([{"query": ip, "fields": fields} for ip in chunk]).encode("utf-8")
        req = urllib.request.Request(
            "http://ip-api.com/batch",
            data=payload,
            headers={"Content-Type": "application/json", "User-Agent": "nulkast-fw-analytics/1.0"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                items = json.loads(resp.read().decode("utf-8"))
            for item in items:
                ip = item.get("query")
                if not ip:
                    continue
                if item.get("status") == "success":
                    org = item.get("org") or ""
                    isp = item.get("isp") or ""
                    ptr = item.get("reverse") or ""
                    asn_full = item.get("as") or ""
                    asn = asn_full.split()[0] if asn_full else ""
                    out[ip] = {
                        "country": item.get("countryCode") or "",
                        "city": item.get("city") or "",
                        "isp": isp,
                        "org": org or isp,
                        "asn": asn,
                        "ptr": ptr,
                        "hosting": bool(item.get("hosting", False)),
                        "proxy": bool(item.get("proxy", False)),
                        "app_label": infer_app_label(ip, org, isp, ptr),
                    }
        except Exception:
            pass
        if i + 100 < len(ips):
            time.sleep(1.5)  # Polite rate limit (<40 req/min)
    return out


def enrich_missing_ips(max_new: int = 400) -> dict:
    """Find top public remote IPs in flows.parquet not yet cached, enrich them, and update ip_enrichment.parquet."""
    flows_dir = PARQUET_DIR / "flows"
    if not flows_dir.exists() or not any(flows_dir.glob("*.parquet")):
        return {"total_cached": 0, "newly_enriched": 0}

    con = duckdb.connect()
    top_ips = [
        r[0]
        for r in con.execute(
            f"""
            SELECT dst_ip, COALESCE(SUM(bytes_orig + bytes_reply), 0) AS total_b
            FROM read_parquet('{flows_dir}/*.parquet')
            GROUP BY 1
            ORDER BY 2 DESC
            LIMIT 1000
            """
        ).fetchall()
    ]
    con.close()

    cache = load_cache()
    missing = [ip for ip in top_ips if ip not in cache and not is_private_ip(ip)][:max_new]

    newly = 0
    if missing:
        fetched = batch_lookup_ip_api(missing)
        cache.update(fetched)
        newly = len(fetched)
        save_cache(cache)

    # Always refresh app_label & parquet
    for ip, info in cache.items():
        info["app_label"] = infer_app_label(
            ip, info.get("org", ""), info.get("isp", ""), info.get("ptr", "")
        )
    if cache:
        save_cache(cache)
    pq_rows = write_enrichment_parquet(cache)
    return {"total_cached": pq_rows, "newly_enriched": newly, "pending_missing": max(0, len(top_ips) - len(cache))}


if __name__ == "__main__":
    print(json.dumps(enrich_missing_ips(), indent=2))
