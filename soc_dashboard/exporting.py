from __future__ import annotations

from flask import Blueprint, Response, request
from flask_login import login_required
from sqlalchemy import or_

from .models import Alert, SecurityLog
from .utils import parse_dt

bp = Blueprint("exporting", __name__)


@bp.route("/export/logs.csv", methods=["GET"])
@login_required
def export_logs_csv():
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

    rows = query.order_by(SecurityLog.id.asc()).all()

    def gen():
        # UTF-8 BOM helps Excel on Windows open as UTF-8
        yield "\ufeff"
        yield "id,created_at,ip_address,event_type,status,severity\n"
        for r in rows:
            created = r.created_at.isoformat() if r.created_at else ""
            ip_addr = (r.ip_address or "").replace('"', '""')
            event_type_v = (r.event_type or "").replace('"', '""')
            status_v = (r.status or "").replace('"', '""')
            sev_v = (r.severity or "").replace('"', '""')
            yield f'{r.id},"{created}","{ip_addr}","{event_type_v}","{status_v}","{sev_v}"\n'

    headers = {
        "Content-Disposition": 'attachment; filename="logs.csv"',
        "Cache-Control": "no-store",
    }
    return Response(gen(), mimetype="text/csv; charset=utf-8", headers=headers)


@bp.route("/export/alerts.csv", methods=["GET"])
@login_required
def export_alerts_csv():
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

    rows = query.order_by(Alert.id.asc()).all()

    def gen():
        yield "\ufeff"
        yield "id,created_at,ip_address,severity,status,rule_name,message\n"
        for r in rows:
            created = r.created_at.isoformat() if r.created_at else ""
            ip_addr = (r.ip_address or "").replace('"', '""')
            sev_v = (r.severity or "").replace('"', '""')
            status_v = (r.status or "").replace('"', '""')
            rule = (r.rule_name or "").replace('"', '""')
            msg = (r.message or "").replace('"', '""')
            yield f'{r.id},"{created}","{ip_addr}","{sev_v}","{status_v}","{rule}","{msg}"\n'

    headers = {
        "Content-Disposition": 'attachment; filename="alerts.csv"',
        "Cache-Control": "no-store",
    }
    return Response(gen(), mimetype="text/csv; charset=utf-8", headers=headers)

