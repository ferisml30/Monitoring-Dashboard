from __future__ import annotations

import os

from sqlalchemy import text
from werkzeug.security import generate_password_hash

from .extensions import db
from .models import User


def ensure_admin_user() -> None:
    admin_username = os.environ.get("ADMIN_USERNAME", "admin")
    admin_password = os.environ.get("ADMIN_PASSWORD", "admin123-change-me")
    existing = User.query.filter_by(username=admin_username).first()
    if existing:
        return
    u = User(username=admin_username, password_hash=generate_password_hash(admin_password))
    db.session.add(u)
    db.session.commit()


def _table_columns(table_name: str) -> set[str]:
    rows = db.session.execute(text(f"PRAGMA table_info({table_name})")).fetchall()
    # PRAGMA table_info columns: cid, name, type, notnull, dflt_value, pk
    return {r[1] for r in rows}


def ensure_schema() -> None:
    """
    Lightweight schema migration for SQLite without Alembic.
    Adds missing columns/indexes when running against an existing database.
    """
    existing_tables = {
        r[0] for r in db.session.execute(text("SELECT name FROM sqlite_master WHERE type='table'")).fetchall()
    }

    if "security_log" in existing_tables:
        cols = _table_columns("security_log")
        if "severity" not in cols:
            db.session.execute(text("ALTER TABLE security_log ADD COLUMN severity VARCHAR(20) NOT NULL DEFAULT 'INFO'"))
        if "created_at" not in cols:
            # SQLite limitation: cannot add column with non-constant default (e.g. CURRENT_TIMESTAMP)
            db.session.execute(text("ALTER TABLE security_log ADD COLUMN created_at DATETIME"))
            db.session.execute(text("UPDATE security_log SET created_at = CURRENT_TIMESTAMP WHERE created_at IS NULL"))
        if "raw" not in cols:
            db.session.execute(text("ALTER TABLE security_log ADD COLUMN raw TEXT"))

        db.session.execute(
            text("CREATE INDEX IF NOT EXISTS ix_security_log_event_type_created_at ON security_log (event_type, created_at)")
        )
        db.session.execute(
            text("CREATE INDEX IF NOT EXISTS ix_security_log_ip_address_created_at ON security_log (ip_address, created_at)")
        )
        db.session.execute(text("CREATE INDEX IF NOT EXISTS ix_security_log_severity ON security_log (severity)"))
        db.session.execute(text("CREATE INDEX IF NOT EXISTS ix_security_log_created_at ON security_log (created_at)"))

    if "alert" in existing_tables:
        cols = _table_columns("alert")
        if "severity" not in cols:
            db.session.execute(text("ALTER TABLE alert ADD COLUMN severity VARCHAR(20) NOT NULL DEFAULT 'LOW'"))
        if "rule_name" not in cols:
            db.session.execute(text("ALTER TABLE alert ADD COLUMN rule_name VARCHAR(100)"))
        if "status" not in cols:
            db.session.execute(text("ALTER TABLE alert ADD COLUMN status VARCHAR(20) NOT NULL DEFAULT 'OPEN'"))
        if "created_at" not in cols:
            db.session.execute(text("ALTER TABLE alert ADD COLUMN created_at DATETIME"))
            db.session.execute(text("UPDATE alert SET created_at = CURRENT_TIMESTAMP WHERE created_at IS NULL"))

        db.session.execute(text("CREATE INDEX IF NOT EXISTS ix_alert_severity ON alert (severity)"))
        db.session.execute(text("CREATE INDEX IF NOT EXISTS ix_alert_status ON alert (status)"))
        db.session.execute(text("CREATE INDEX IF NOT EXISTS ix_alert_created_at ON alert (created_at)"))

    # If user table doesn't exist, create_all() will handle it.
    db.session.commit()

