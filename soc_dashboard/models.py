from __future__ import annotations

from datetime import datetime, timezone

from flask_login import UserMixin

from .extensions import db


class SecurityLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(100))
    event_type = db.Column(db.String(100))
    status = db.Column(db.String(50))
    severity = db.Column(db.String(20), nullable=False, default="INFO", index=True)
    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc), index=True)
    raw = db.Column(db.Text, nullable=True)

    __table_args__ = (
        db.Index("ix_security_log_event_type_created_at", "event_type", "created_at"),
        db.Index("ix_security_log_ip_address_created_at", "ip_address", "created_at"),
    )


class Alert(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    message = db.Column(db.String(255))
    ip_address = db.Column(db.String(100))
    severity = db.Column(db.String(20), nullable=False, default="LOW", index=True)
    rule_name = db.Column(db.String(100), nullable=True)
    status = db.Column(db.String(20), nullable=False, default="OPEN", index=True)
    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc), index=True)


class User(db.Model, UserMixin):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc), index=True)

