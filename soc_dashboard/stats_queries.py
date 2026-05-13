from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import text

from .extensions import db


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def hour_floor(dt: datetime) -> datetime:
    return dt.replace(minute=0, second=0, microsecond=0)


def hour_labels_and_keys(start: datetime, hours: int) -> tuple[list[str], list[str]]:
    """Return display labels and SQLite strftime keys for each hour bucket."""
    labels: list[str] = []
    keys: list[str] = []
    t = hour_floor(start)
    for _ in range(hours):
        keys.append(t.strftime("%Y-%m-%d %H"))
        labels.append(t.strftime("%H:00"))
        t += timedelta(hours=1)
    return labels, keys


def dashboard_stats_payload(*, hours: int = 24) -> dict[str, Any]:
    """
    Aggregate metrics for the monitoring dashboard (SQLite-oriented queries).
    """
    now = utc_now()
    start = hour_floor(now - timedelta(hours=hours))
    start_sql = start.replace(tzinfo=None).strftime("%Y-%m-%d %H:%M:%S")
    last_hour_sql = (now - timedelta(hours=1)).replace(tzinfo=None).strftime("%Y-%m-%d %H:%M:%S")

    labels, keys = hour_labels_and_keys(start, hours)
    key_index = {k: i for i, k in enumerate(keys)}

    zeros = [0] * hours

    # --- Alerts: hourly by severity + resolved counts ---
    alert_rows = db.session.execute(
        text(
            """
            SELECT strftime('%Y-%m-%d %H', created_at) AS hk,
                   SUM(CASE WHEN severity = 'MEDIUM' THEN 1 ELSE 0 END),
                   SUM(CASE WHEN severity = 'HIGH' THEN 1 ELSE 0 END),
                   SUM(CASE WHEN severity = 'CRITICAL' THEN 1 ELSE 0 END),
                   SUM(CASE WHEN status = 'RESOLVED' THEN 1 ELSE 0 END)
            FROM alert
            WHERE created_at >= :start_sql
            GROUP BY hk
            ORDER BY hk
            """
        ),
        {"start_sql": start_sql},
    ).fetchall()

    hourly_medium = zeros.copy()
    hourly_high = zeros.copy()
    hourly_critical = zeros.copy()
    hourly_resolved = zeros.copy()

    for hk, med, hi, crit, res in alert_rows:
        if not hk:
            continue
        idx = key_index.get(str(hk))
        if idx is None:
            continue
        hourly_medium[idx] = int(med or 0)
        hourly_high[idx] = int(hi or 0)
        hourly_critical[idx] = int(crit or 0)
        hourly_resolved[idx] = int(res or 0)

    # Totals in window (also include LOW in "info" but not in headline KPIs)
    totals_row = db.session.execute(
        text(
            """
            SELECT
              SUM(CASE WHEN severity = 'MEDIUM' THEN 1 ELSE 0 END),
              SUM(CASE WHEN severity = 'HIGH' THEN 1 ELSE 0 END),
              SUM(CASE WHEN severity = 'CRITICAL' THEN 1 ELSE 0 END),
              SUM(CASE WHEN status = 'RESOLVED' THEN 1 ELSE 0 END),
              SUM(CASE WHEN status = 'OPEN' THEN 1 ELSE 0 END),
              SUM(CASE WHEN status = 'ACK' THEN 1 ELSE 0 END),
              COUNT(*)
            FROM alert
            WHERE created_at >= :start_sql
            """
        ),
        {"start_sql": start_sql},
    ).fetchone()

    if totals_row:
        (
            win_medium,
            win_high,
            win_critical,
            win_resolved,
            win_open,
            win_ack,
            win_all,
        ) = totals_row
    else:
        win_medium = win_high = win_critical = win_resolved = win_open = win_ack = win_all = 0

    # --- Logs: hourly volume + success vs failed (for line chart) ---
    log_rows = db.session.execute(
        text(
            """
            SELECT strftime('%Y-%m-%d %H', created_at) AS hk,
                   COUNT(*),
                   SUM(CASE WHEN UPPER(IFNULL(status,'')) = 'SUCCESS' THEN 1 ELSE 0 END),
                   SUM(CASE WHEN UPPER(IFNULL(status,'')) = 'FAILED' THEN 1 ELSE 0 END)
            FROM security_log
            WHERE created_at >= :start_sql
            GROUP BY hk
            ORDER BY hk
            """
        ),
        {"start_sql": start_sql},
    ).fetchall()

    hourly_logs_total = zeros.copy()
    hourly_logs_ok = zeros.copy()
    hourly_logs_fail = zeros.copy()
    for hk, cnt, okc, fc in log_rows:
        if not hk:
            continue
        idx = key_index.get(str(hk))
        if idx is None:
            continue
        hourly_logs_total[idx] = int(cnt or 0)
        hourly_logs_ok[idx] = int(okc or 0)
        hourly_logs_fail[idx] = int(fc or 0)

    # --- Login-style breakdown (last hour) ---
    login_rows = db.session.execute(
        text(
            """
            SELECT event_type, status, COUNT(*)
            FROM security_log
            WHERE created_at >= :last_hour_sql
              AND IFNULL(event_type,'') IN ('LOGIN','FAILED_LOGIN','PASSWORD_CHANGE')
            GROUP BY event_type, status
            """
        ),
        {"last_hour_sql": last_hour_sql},
    ).fetchall()

    successful = 0
    invalid = 0
    reset_c = 0
    for et, st, c in login_rows:
        et_u = (et or "").upper()
        st_u = (st or "").upper()
        n = int(c or 0)
        if et_u == "LOGIN" and st_u == "SUCCESS":
            successful += n
        elif et_u == "FAILED_LOGIN":
            invalid += n
        elif et_u == "PASSWORD_CHANGE":
            reset_c += n
        elif et_u == "LOGIN" and st_u == "FAILED":
            invalid += n

    # --- Event-type totals last 24h (top categories for horizontal stacked bar) ---
    et_rows = db.session.execute(
        text(
            """
            SELECT IFNULL(event_type,'UNKNOWN') AS et, COUNT(*) AS c
            FROM security_log
            WHERE created_at >= :start_sql
            GROUP BY et
            ORDER BY c DESC
            LIMIT 8
            """
        ),
        {"start_sql": start_sql},
    ).fetchall()

    event_types = [{"event_type": r[0], "count": int(r[1] or 0)} for r in et_rows]

    # --- Recent "streams" (latest logs as activity feed) ---
    recent_logs = db.session.execute(
        text(
            """
            SELECT id, event_type, ip_address, status, severity, created_at
            FROM security_log
            ORDER BY id DESC
            LIMIT 8
            """
        )
    ).fetchall()

    streams = []
    for rid, et, ip, st, sev, cat in recent_logs:
        streams.append(
            {
                "id": rid,
                "application": (et or "EVENT")[:24],
                "source": (ip or "-")[:40],
                "status": st or "-",
                "severity": sev or "INFO",
                "created_at": cat.isoformat() if hasattr(cat, "isoformat") else str(cat),
            }
        )

    # --- Alert status donut (window) ---
    status_mix_rows = db.session.execute(
        text(
            """
            SELECT IFNULL(status,'UNKNOWN'), COUNT(*)
            FROM alert
            WHERE created_at >= :start_sql
            GROUP BY status
            """
        ),
        {"start_sql": start_sql},
    ).fetchall()
    alert_status_mix: dict[str, int] = defaultdict(int)
    for st, c in status_mix_rows:
        alert_status_mix[str(st)] = int(c or 0)

    open_total = int(win_open or 0)

    stack_rows = db.session.execute(
        text(
            """
            SELECT IFNULL(event_type,'UNKNOWN') AS et,
                   SUM(CASE WHEN UPPER(IFNULL(status,'')) = 'SUCCESS' THEN 1 ELSE 0 END),
                   SUM(CASE WHEN UPPER(IFNULL(status,'')) = 'FAILED' THEN 1 ELSE 0 END)
            FROM security_log
            WHERE created_at >= :start_sql
            GROUP BY et
            ORDER BY COUNT(*) DESC
            LIMIT 6
            """
        ),
        {"start_sql": start_sql},
    ).fetchall()
    ev_labels = [str(r[0]) for r in stack_rows]
    ev_ok = [int(r[1] or 0) for r in stack_rows]
    ev_fail = [int(r[2] or 0) for r in stack_rows]

    return {
        "generated_at": now.isoformat(),
        "window_hours": hours,
        "hour_labels": labels,
        "kpis": {
            "moderate": {
                "label": "Moderate",
                "total": int(win_medium or 0),
                "series": hourly_medium,
            },
            "high": {
                "label": "High",
                "total": int(win_high or 0),
                "series": hourly_high,
            },
            "critical": {
                "label": "Critical",
                "total": int(win_critical or 0),
                "series": hourly_critical,
            },
            "resolved": {
                "label": "Resolved",
                "total": int(win_resolved or 0),
                "series": hourly_resolved,
            },
        },
        "logs_hourly": {
            "labels": labels,
            "success": hourly_logs_ok,
            "failed": hourly_logs_fail,
            "total": hourly_logs_total,
        },
        "login_last_hour": {
            "successful": successful,
            "failed_or_invalid": invalid,
            "password_related": reset_c,
        },
        "events_by_type": event_types,
        "events_stacked": {"labels": ev_labels, "success": ev_ok, "failed": ev_fail},
        "alert_status_mix": dict(alert_status_mix),
        "streams": streams,
        "meta": {
            "alerts_in_window": int(win_all or 0),
            "open_in_window": open_total,
            "ack_in_window": int(win_ack or 0),
        },
    }
