#!/usr/bin/env python3
"""
Hardened Live Threat Monitor
- Uses psutil for connections & process mapping (no sudo)
- Filters private/reserved IPs with ipaddress
- Caches AbuseIPDB results (TTL)
- Uses requests.Session with retries
- Logs to SQLite for integrity and querying
- Optional Discord webhook with HMAC signature
"""

import os
import sys
import time
import json
import hmac
import sqlite3
import signal
import logging
import threading
import ipaddress
from hashlib import sha256
from datetime import datetime, timedelta
from concurrent.futures import ThreadPoolExecutor, as_completed

import psutil
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

# CONFIG from environment
ABUSE_KEY = os.getenv("ABUSEIPDB_KEY")
DISCORD_WEBHOOK = os.getenv("DISCORD_WEBHOOK")
WEBHOOK_SECRET = os.getenv("WEBHOOK_SECRET")  # optional HMAC secret
SLEEP_INTERVAL = int(os.getenv("SLEEP_INTERVAL", "60"))
THRESHOLD = int(os.getenv("THRESHOLD", "60"))
CACHE_TTL = int(os.getenv("CACHE_TTL", "3600"))  # seconds
MAX_WORKERS = int(os.getenv("MAX_WORKERS", "6"))
DB_FILE = os.getenv("DB_FILE", "threat_log.db")

if not ABUSE_KEY:
    print("ERROR: Set ABUSEIPDB_KEY environment variable.")
    sys.exit(1)

# Logging
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

# HTTP session with retries
session = requests.Session()
retries = Retry(total=3, backoff_factor=1, status_forcelist=[429,500,502,503,504])
session.mount("https://", HTTPAdapter(max_retries=retries))
session.mount("http://", HTTPAdapter(max_retries=retries))

# In-memory cache: ip -> (score, country, timestamp)
cache = {}
cache_lock = threading.Lock()

# Graceful shutdown
stop_event = threading.Event()
def handle_sig(signum, frame):
    logging.info("Shutdown signal received.")
    stop_event.set()
signal.signal(signal.SIGINT, handle_sig)
signal.signal(signal.SIGTERM, handle_sig)

# DB helpers
def init_db():
    conn = sqlite3.connect(DB_FILE, check_same_thread=False)
    cur = conn.cursor()
    cur.execute("""
    CREATE TABLE IF NOT EXISTS threats (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT,
        ip TEXT,
        score INTEGER,
        country TEXT,
        city TEXT,
        isp TEXT,
        org TEXT,
        status TEXT,
        process TEXT
    )""")
    conn.commit()
    return conn

db_conn = init_db()

def insert_db(record):
    cur = db_conn.cursor()
    cur.execute("""
        INSERT INTO threats (ts, ip, score, country, city, isp, org, status, process)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (record['ts'], record['ip'], record['score'], record['country'], record['city'],
          record['isp'], record['org'], record['status'], record.get('process')))
    db_conn.commit()

# Helpers
def is_public_ip(ip_str):
    try:
        ip = ipaddress.ip_address(ip_str)
        return not (ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_multicast or ip.is_link_local)
    except ValueError:
        return False

def get_active_remote_ips():
    """Use psutil to enumerate network connections and return public remote IPs with process info."""
    conns = psutil.net_connections(kind='inet')
    results = {}  # ip -> set(process info strings)
    for c in conns:
        raddr = c.raddr
        if not raddr:
            continue
        ip = raddr.ip if hasattr(raddr, "ip") else raddr[0]
        if not is_public_ip(ip):
            continue
        proc_info = ""
        try:
            if c.pid:
                p = psutil.Process(c.pid)
                proc_info = f"{p.pid}:{p.name()}:{' '.join(p.cmdline()[:5])}"
        except Exception:
            proc_info = f"pid:{c.pid}"
        results.setdefault(ip, set()).add(proc_info)
    return results  # { ip: {proc_info,...}, ... }

def abuseipdb_check(ip):
    """Check cache first, then query AbuseIPDB"""
    now = datetime.utcnow()
    with cache_lock:
        entry = cache.get(ip)
        if entry and (now - entry['ts']).total_seconds() < CACHE_TTL:
            return entry['score'], entry['country']
    # Not cached or expired
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Key": ABUSE_KEY, "Accept": "application/json"}
    params = {"ipAddress": ip, "maxAgeInDays": 90}
    try:
        r = session.get(url, headers=headers, params=params, timeout=10)
        r.raise_for_status()
        data = r.json().get("data", {})
        score = int(data.get("abuseConfidenceScore", 0))
        country = data.get("countryCode", "Unknown")
    except Exception as e:
        logging.warning("AbuseIPDB check failed for %s: %s", ip, e)
        score, country = 0, "Unknown"
    with cache_lock:
        cache[ip] = {'score': score, 'country': country, 'ts': now}
    return score, country

def geoip_enrich(ip):
    """Lightweight geoip using ip-api (could be replaced with paid provider)"""
    try:
        r = session.get(f"http://ip-api.com/json/{ip}", timeout=6)
        data = r.json()
        return data.get("city","Unknown"), data.get("isp","Unknown"), data.get("org","Unknown")
    except Exception:
        return "Unknown","Unknown","Unknown"

def sign_payload(payload):
    if not WEBHOOK_SECRET:
        return None
    mac = hmac.new(WEBHOOK_SECRET.encode(), payload.encode(), sha256).hexdigest()
    return mac

def send_discord(ip, score, country, city, isp):
    if not DISCORD_WEBHOOK:
        return
    embed = {
        "username": "ThreatMonitor",
        "embeds": [{
            "title": "Suspicious IP Detected",
            "fields": [
                {"name":"IP","value":ip,"inline":True},
                {"name":"Score","value":str(score),"inline":True},
                {"name":"Country","value":country,"inline":True},
                {"name":"City","value":city,"inline":True},
                {"name":"ISP","value":isp,"inline":True}
            ],
            "ts": datetime.utcnow().isoformat()
        }]
    }
    payload = json.dumps(embed)
    headers = {"Content-Type":"application/json"}
    if WEBHOOK_SECRET:
        headers["X-Monitor-Signature"] = sign_payload(payload)
    try:
        r = session.post(DISCORD_WEBHOOK, data=payload, headers=headers, timeout=8)
        if r.status_code not in (200,204):
            logging.warning("Discord webhook returned %s: %s", r.status_code, r.text)
        else:
            logging.info("Discord alert sent for %s", ip)
    except Exception as e:
        logging.warning("Failed to send Discord alert: %s", e)

def process_ip(ip, proc_infos):
    score, country = abuseipdb_check(ip)
    city, isp, org = geoip_enrich(ip)
    status = "MALICIOUS" if score >= THRESHOLD else "SAFE"
    rec = {
        "ts": datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S"),
        "ip": ip,
        "score": score,
        "country": country,
        "city": city,
        "isp": isp,
        "org": org,
        "status": status,
        "process": ";".join(proc_infos) if proc_infos else ""
    }
    insert_db(rec)
    if status == "MALICIOUS":
        logging.warning("ALERT %s score=%s country=%s", ip, score, country)
        send_discord(ip, score, country, city, isp)
    return rec

def main_loop():
    logging.info("Starting hardened monitor...")
    seen = {}  # ip -> last_seen_ts
    executor = ThreadPoolExecutor(max_workers=MAX_WORKERS)

    try:
        while not stop_event.is_set():
            ip_map = get_active_remote_ips()
            futures = {}
            for ip, procs in ip_map.items():
                # rotate seen cache periodically to allow re-checks
                last_seen = seen.get(ip)
                if last_seen and (datetime.utcnow() - last_seen).total_seconds() < CACHE_TTL/2:
                    continue
                seen[ip] = datetime.utcnow()
                futures[executor.submit(process_ip, ip, procs)] = ip

            for fut in as_completed(futures):
                try:
                    rec = fut.result()
                    logging.debug("Processed %s -> %s", rec['ip'], rec['status'])
                except Exception as e:
                    logging.exception("Exception while processing IP: %s", e)

            # prune seen map to avoid memory growth
            cutoff = datetime.utcnow() - timedelta(seconds=CACHE_TTL*2)
            seen = {ip:ts for ip,ts in seen.items() if ts > cutoff}
            # Sleep with interrupt support
            for _ in range(int(SLEEP_INTERVAL)):
                if stop_event.is_set(): break
                time.sleep(1)
    finally:
        executor.shutdown(wait=True)
        db_conn.close()
        logging.info("Monitor stopped cleanly.")

if __name__ == "__main__":
    main_loop()
