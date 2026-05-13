"""
Continuous SOC log simulator — varied random events, IPs, and payloads.

Uses session cookie login then POST /api/log in a loop.

Environment:
  SIEM_BASE_URL      default http://127.0.0.1:5000
  SIEM_USERNAME      default admin
  SIEM_PASSWORD      default admin123-change-me
  SIEM_MIN_INTERVAL  seconds between sends (default 0.4)
  SIEM_MAX_INTERVAL  seconds (default 2.8)

Examples:
  python simulator/generate_logs.py
  python simulator/generate_logs.py --min 0.2 --max 1.5
"""
from __future__ import annotations

import argparse
import os
import random
import string
import time

import requests

BASE_URL = os.environ.get("SIEM_BASE_URL", "http://127.0.0.1:5000")
USERNAME = os.environ.get("SIEM_USERNAME", "admin")
PASSWORD = os.environ.get("SIEM_PASSWORD", "admin123-change-me")

# Internal / DMZ / lab — triggers rules only if FAILED_LOGIN or suspicious IP from detector
INTERNAL_IPV4 = [
    "10.0.0.5",
    "10.12.4.88",
    "172.16.20.1",
    "192.168.1.10",
    "192.168.1.20",
    "192.168.50.100",
    "192.168.122.45",
]

# Suspicious / external-style (detector flags 45.12.33.21)
EXTERNAL_IPV4 = [
    "45.12.33.21",
    "185.220.101.44",
    "91.234.12.8",
    "203.0.113.77",
    "198.51.100.22",
]

# Random plausible public IPs (won't match suspicious list unless we sample EXTERNAL)
def random_public_ipv4(rng: random.Random) -> str:
    # Skip RFC reserved ranges loosely — enough for demo
    while True:
        a = rng.randint(1, 223)
        if a in (10, 127, 169, 172, 192):
            continue
        b, c, d = rng.randint(0, 255), rng.randint(0, 255), rng.randint(1, 254)
        return f"{a}.{b}.{c}.{d}"


USERS = [
    "svc_backup",
    "jdoe",
    "admin",
    "api_reader",
    "guest",
    "svc_k8s",
    "mysql_agent",
    "helpdesk01",
]

HOSTS = [
    "auth-01.corp.local",
    "edge-fw-02.corp.local",
    "web-prod-03.corp.local",
    "db-replica.corp.local",
    "vpn-gw.corp.local",
]

# Weighted distribution: common noise vs security-relevant events
EVENT_TYPES = [
    # auth (common)
    ("LOGIN", 18),
    ("LOGOUT", 6),
    ("FAILED_LOGIN", 10),
    ("PASSWORD_CHANGE", 4),
    ("MFA_CHALLENGE", 5),
    ("SESSION_EXPIRED", 5),
    # network / perimeter
    ("FIREWALL_ALLOW", 14),
    ("FIREWALL_DENY", 8),
    ("IDS_ALERT", 5),
    ("DNS_QUERY", 10),
    ("PROXY_CONNECT", 6),
    # endpoints / apps
    ("FILE_ACCESS", 8),
    ("API_CALL", 12),
    ("ADMIN_ACTION", 3),
    ("CONFIG_CHANGE", 2),
    ("USB_MOUNT", 1),
    ("AV_SCAN", 7),
    ("PATCH_APPLIED", 4),
]

EVENT_WEIGHTS = [w for _, w in EVENT_TYPES]
EVENT_LABELS = [e for e, _ in EVENT_TYPES]

STATUSES = [
    ("SUCCESS", 42),
    ("FAILED", 14),
    ("DENIED", 8),
    ("BLOCKED", 5),
    ("TIMEOUT", 4),
    ("ALLOWED", 18),
    ("INFO", 9),
]

STATUS_WEIGHTS = [w for _, w in STATUSES]
STATUS_LABELS = [s for s, _ in STATUSES]

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/124.0",
    "curl/8.5.0",
    "python-requests/2.31",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4)",
    "Go-http-client/1.1",
]

COUNTRIES = ["ID", "US", "SG", "NL", "DE", "JP", "AU", "GB"]


def pick_ip(rng: random.Random) -> str:
    roll = rng.random()
    if roll < 0.55:
        return rng.choice(INTERNAL_IPV4)
    if roll < 0.82:
        return rng.choice(EXTERNAL_IPV4)
    return random_public_ipv4(rng)


def random_trace_id(rng: random.Random) -> str:
    return "".join(rng.choices(string.hexdigits.lower(), k=16))


def build_payload(rng: random.Random) -> dict:
    event = rng.choices(EVENT_LABELS, weights=EVENT_WEIGHTS, k=1)[0]
    status = rng.choices(STATUS_LABELS, weights=STATUS_WEIGHTS, k=1)[0]

    # Coherent auth-ish pairs sometimes
    if event in ("LOGIN", "FAILED_LOGIN", "MFA_CHALLENGE"):
        if event == "FAILED_LOGIN":
            status = rng.choices(["FAILED", "DENIED", "TIMEOUT"], weights=[70, 20, 10], k=1)[0]
        elif event == "LOGIN" and rng.random() < 0.88:
            status = "SUCCESS"

    ip = pick_ip(rng)

    data: dict = {
        "ip_address": ip,
        "event_type": event,
        "status": status,
    }

    # Rich metadata (stored in SecurityLog.raw as JSON)
    if rng.random() < 0.75:
        data["user"] = rng.choice(USERS)
    if rng.random() < 0.5:
        data["hostname"] = rng.choice(HOSTS)
    if rng.random() < 0.45:
        data["user_agent"] = rng.choice(USER_AGENTS)
    if rng.random() < 0.35:
        data["src_country"] = rng.choice(COUNTRIES)
    if rng.random() < 0.4:
        data["bytes_in"] = rng.randint(64, 9_999_999)
    if rng.random() < 0.35:
        data["duration_ms"] = rng.randint(1, 120_000)
    if rng.random() < 0.25:
        data["rule_id"] = f"SIG-{rng.randint(1000, 9999)}"
    if rng.random() < 0.3:
        data["trace_id"] = random_trace_id(rng)
    if rng.random() < 0.15:
        data["reason"] = rng.choice(
            [
                "invalid_credentials",
                "account_locked",
                "geo_blocked",
                "rate_limited",
                "certificate_error",
            ]
        )

    return data


def ensure_login(sess: requests.Session) -> None:
    r = sess.get(f"{BASE_URL}/login", timeout=10)
    r.raise_for_status()
    r2 = sess.post(
        f"{BASE_URL}/login",
        data={"username": USERNAME, "password": PASSWORD},
        timeout=10,
        allow_redirects=False,
    )
    if r2.status_code not in (200, 302):
        raise RuntimeError(f"Login failed: HTTP {r2.status_code}")


def parse_interval_env(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def main() -> None:
    parser = argparse.ArgumentParser(description="SOC dashboard log simulator")
    parser.add_argument(
        "--min",
        type=float,
        default=parse_interval_env("SIEM_MIN_INTERVAL", 0.4),
        help="Min seconds between posts",
    )
    parser.add_argument(
        "--max",
        type=float,
        default=parse_interval_env("SIEM_MAX_INTERVAL", 2.8),
        help="Max seconds between posts",
    )
    args = parser.parse_args()
    lo, hi = min(args.min, args.max), max(args.min, args.max)

    rng = random.Random()
    session = requests.Session()

    print(f"Simulator → {BASE_URL} as {USERNAME} | interval {lo:.2f}–{hi:.2f}s | Ctrl+C stop")
    ensure_login(session)

    n = 0
    try:
        while True:
            payload = build_payload(rng)
            try:
                resp = session.post(f"{BASE_URL}/api/log", json=payload, timeout=15)
                if resp.status_code in (401, 302):
                    ensure_login(session)
                    resp = session.post(f"{BASE_URL}/api/log", json=payload, timeout=15)
                n += 1
                if resp.status_code != 200:
                    print(f"[{n}] HTTP {resp.status_code}", payload.get("event_type"))
                elif n % 25 == 0:
                    print(f"[{n}] ok … latest {payload.get('event_type')} / {payload.get('status')}")
            except requests.RequestException as e:
                print("Request error:", e)

            time.sleep(rng.uniform(lo, hi))
    except KeyboardInterrupt:
        print(f"\nStopped after {n} events.")


if __name__ == "__main__":
    main()
