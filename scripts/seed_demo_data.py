"""
Seed demo SecurityLog + Alert rows into the configured SQLite DB.

Usage (from project root):

    python scripts/seed_demo_data.py

Uses the same DATABASE_URL / ADMIN_* as your app (.env optional).
"""
from __future__ import annotations

import argparse
import json
import os
import random
import sys

# Project root = parent of scripts/
_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from datetime import datetime, timedelta, timezone

from soc_dashboard import create_app
from soc_dashboard.extensions import db
from soc_dashboard.models import Alert, SecurityLog


def utc_now():
    return datetime.now(timezone.utc)


EVENTS = ["LOGIN", "FAILED_LOGIN", "PASSWORD_CHANGE"]
IPS = ["192.168.1.10", "192.168.1.20", "10.0.0.5", "45.12.33.21"]


def main() -> None:
    parser = argparse.ArgumentParser(description="Seed demo security logs and alerts.")
    parser.add_argument("--rows", type=int, default=120, help="Number of log rows to insert")
    args = parser.parse_args()

    app = create_app()
    rng = random.Random(42)

    with app.app_context():
        now = utc_now()
        for i in range(args.rows):
            minutes_ago = rng.randint(0, 60 * 48)
            ts = now - timedelta(minutes=minutes_ago)
            et = rng.choice(EVENTS)
            st = rng.choice(["SUCCESS", "FAILED"])
            ip = rng.choice(IPS)
            sev = "INFO"
            raw = json.dumps({"ip_address": ip, "event_type": et, "status": st}, ensure_ascii=False)
            row = SecurityLog(
                ip_address=ip,
                event_type=et,
                status=st,
                severity=sev,
                created_at=ts.replace(tzinfo=None),
                raw=raw,
            )
            db.session.add(row)

        # A few synthetic alerts with statuses spread across timeline
        for j in range(min(15, args.rows // 5)):
            ts = now - timedelta(hours=rng.randint(0, 23))
            status = rng.choice(["OPEN", "ACK", "RESOLVED"])
            sev = rng.choice(["LOW", "MEDIUM", "HIGH", "CRITICAL"])
            db.session.add(
                Alert(
                    message=f"Demo alert {j}",
                    ip_address=rng.choice(IPS),
                    severity=sev,
                    rule_name="demo",
                    status=status,
                    created_at=ts.replace(tzinfo=None),
                )
            )

        db.session.commit()
        print(f"Inserted ~{args.rows} logs + demo alerts.")


if __name__ == "__main__":
    main()
