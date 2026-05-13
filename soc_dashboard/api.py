from __future__ import annotations

import json

from flask import Blueprint, Response, jsonify, request
from flask_login import login_required
from sqlalchemy import or_

from detector.alert_engine import detect_alert

from .extensions import db
from .models import Alert, SecurityLog
from .stats_queries import dashboard_stats_payload
from .utils import clamp_int, parse_dt

bp = Blueprint("api", __name__)


@bp.route("/api/log", methods=["POST"])
@login_required
def receive_log():
    data = request.get_json() or {}

    log = SecurityLog(
        ip_address=data.get("ip_address"),
        event_type=data.get("event_type"),
        status=data.get("status"),
        raw=json.dumps(data, ensure_ascii=False),
    )

    db.session.add(log)

    alerts = detect_alert(log)
    for alert_info in alerts:
        if isinstance(alert_info, dict):
            alert_msg = alert_info.get("message") or "Alert"
            severity = alert_info.get("severity") or "LOW"
            rule_name = alert_info.get("rule_name")
            log_severity = alert_info.get("log_severity")
        else:
            alert_msg = str(alert_info)
            severity = "LOW"
            rule_name = None
            log_severity = None

        if log_severity:
            log.severity = log_severity

        alert = Alert(
            message=alert_msg,
            ip_address=log.ip_address,
            severity=severity,
            rule_name=rule_name,
        )
        db.session.add(alert)

    db.session.commit()

    return jsonify({"message": "Log received"})


@bp.route("/api/logs", methods=["GET"])
@login_required
def api_logs():
    limit = clamp_int(request.args.get("limit"), default=50, min_v=1, max_v=500)
    offset = clamp_int(request.args.get("offset"), default=0, min_v=0, max_v=1_000_000)
    q = (request.args.get("q") or "").strip()
    event_type = (request.args.get("event_type") or "").strip()
    severity = (request.args.get("severity") or "").strip()
    ip = (request.args.get("ip") or "").strip()
    from_dt = parse_dt(request.args.get("from"))
    to_dt = parse_dt(request.args.get("to"))

    query = SecurityLog.query
    if q:
        like = f"%{q}%"
        query = query.filter(
            or_(
                SecurityLog.ip_address.ilike(like),
                SecurityLog.event_type.ilike(like),
                SecurityLog.status.ilike(like),
            )
        )
    if event_type:
        query = query.filter(SecurityLog.event_type == event_type)
    if severity:
        query = query.filter(SecurityLog.severity == severity)
    if ip:
        query = query.filter(SecurityLog.ip_address == ip)
    if from_dt:
        query = query.filter(SecurityLog.created_at >= from_dt)
    if to_dt:
        query = query.filter(SecurityLog.created_at <= to_dt)

    total = query.count()
    rows = query.order_by(SecurityLog.id.desc()).limit(limit).offset(offset).all()

    return jsonify(
        {
            "total": total,
            "limit": limit,
            "offset": offset,
            "items": [
                {
                    "id": r.id,
                    "ip_address": r.ip_address,
                    "event_type": r.event_type,
                    "status": r.status,
                    "severity": r.severity,
                    "created_at": r.created_at.isoformat(),
                }
                for r in rows
            ],
        }
    )


@bp.route("/api/alerts", methods=["GET"])
@login_required
def api_alerts():
    limit = clamp_int(request.args.get("limit"), default=50, min_v=1, max_v=500)
    offset = clamp_int(request.args.get("offset"), default=0, min_v=0, max_v=1_000_000)
    severity = (request.args.get("severity") or "").strip()
    status = (request.args.get("status") or "").strip()
    from_dt = parse_dt(request.args.get("from"))
    to_dt = parse_dt(request.args.get("to"))

    query = Alert.query
    if severity:
        query = query.filter(Alert.severity == severity)
    if status:
        query = query.filter(Alert.status == status)
    if from_dt:
        query = query.filter(Alert.created_at >= from_dt)
    if to_dt:
        query = query.filter(Alert.created_at <= to_dt)

    total = query.count()
    rows = query.order_by(Alert.id.desc()).limit(limit).offset(offset).all()

    return jsonify(
        {
            "total": total,
            "limit": limit,
            "offset": offset,
            "items": [
                {
                    "id": r.id,
                    "message": r.message,
                    "ip_address": r.ip_address,
                    "severity": r.severity,
                    "rule_name": r.rule_name,
                    "status": r.status,
                    "created_at": r.created_at.isoformat(),
                }
                for r in rows
            ],
        }
    )


@bp.route("/api/stats/dashboard", methods=["GET"])
@login_required
def api_dashboard_stats():
    hours = clamp_int(request.args.get("hours"), default=24, min_v=6, max_v=168)
    return jsonify(dashboard_stats_payload(hours=hours))

