"""
Export SQLite rows to JSON lines for backup / inspection.

Usage:

    python scripts/dump_sqlite_json.py --out backup.jsonl

Uses DATABASE_URL from environment; defaults to instance/database.db style via app config.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from soc_dashboard import create_app
from soc_dashboard.models import Alert, SecurityLog, User


def row_security_log(r):
    return {
        "table": "security_log",
        "id": r.id,
        "ip_address": r.ip_address,
        "event_type": r.event_type,
        "status": r.status,
        "severity": r.severity,
        "created_at": r.created_at.isoformat() if r.created_at else None,
        "raw": r.raw,
    }


def row_alert(r):
    return {
        "table": "alert",
        "id": r.id,
        "message": r.message,
        "ip_address": r.ip_address,
        "severity": r.severity,
        "rule_name": r.rule_name,
        "status": r.status,
        "created_at": r.created_at.isoformat() if r.created_at else None,
    }


def row_user(r):
    return {
        "table": "user",
        "id": r.id,
        "username": r.username,
        "is_active": r.is_active,
        "created_at": r.created_at.isoformat() if r.created_at else None,
        # never dump password_hash in shared backups — omit or replace
        "password_hash": "***redacted***",
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True, help="Output .jsonl path")
    args = ap.parse_args()

    app = create_app()
    with app.app_context():
        with open(args.out, "w", encoding="utf-8") as f:
            for r in User.query.order_by(User.id).all():
                f.write(json.dumps(row_user(r), ensure_ascii=False) + "\n")
            for r in SecurityLog.query.order_by(SecurityLog.id).all():
                f.write(json.dumps(row_security_log(r), ensure_ascii=False) + "\n")
            for r in Alert.query.order_by(Alert.id).all():
                f.write(json.dumps(row_alert(r), ensure_ascii=False) + "\n")
    print("Wrote", args.out)


if __name__ == "__main__":
    main()
