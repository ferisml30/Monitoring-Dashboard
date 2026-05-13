from __future__ import annotations

import json
import time

from flask import Blueprint, Response, current_app, request
from flask_login import login_required

from .models import Alert, SecurityLog
from .utils import clamp_int

bp = Blueprint("streaming", __name__)


@bp.route("/stream", methods=["GET"])
@login_required
def stream():
    last_log_id = clamp_int(request.args.get("last_log_id"), default=0, min_v=0, max_v=2_000_000_000)
    last_alert_id = clamp_int(request.args.get("last_alert_id"), default=0, min_v=0, max_v=2_000_000_000)
    app = current_app._get_current_object()

    def gen():
        nonlocal last_log_id, last_alert_id
        # Streaming runs after the view returns; Flask pops the request context.
        # DB access needs a persistent application context for the whole generator.
        with app.app_context():
            yield "event: hello\ndata: {}\n\n"

            while True:
                new_logs = (
                    SecurityLog.query.filter(SecurityLog.id > last_log_id)
                    .order_by(SecurityLog.id.asc())
                    .limit(200)
                    .all()
                )
                for r in new_logs:
                    last_log_id = max(last_log_id, r.id)
                    payload = json.dumps(
                        {
                            "id": r.id,
                            "ip_address": r.ip_address,
                            "event_type": r.event_type,
                            "status": r.status,
                            "severity": r.severity,
                            "created_at": r.created_at.isoformat(),
                        }
                    )
                    yield f"event: log\ndata: {payload}\n\n"

                new_alerts = (
                    Alert.query.filter(Alert.id > last_alert_id)
                    .order_by(Alert.id.asc())
                    .limit(200)
                    .all()
                )
                for r in new_alerts:
                    last_alert_id = max(last_alert_id, r.id)
                    payload = json.dumps(
                        {
                            "id": r.id,
                            "message": r.message,
                            "ip_address": r.ip_address,
                            "severity": r.severity,
                            "rule_name": r.rule_name,
                            "status": r.status,
                            "created_at": r.created_at.isoformat(),
                        }
                    )
                    yield f"event: alert\ndata: {payload}\n\n"

                time.sleep(1)

    return Response(gen(), mimetype="text/event-stream")
