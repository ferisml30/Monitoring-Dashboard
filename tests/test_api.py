from __future__ import annotations

import json


def test_api_logs_requires_login(client):
    rv = client.get("/api/logs")
    assert rv.status_code == 302


def test_api_logs_returns_json(logged_in_client):
    rv = logged_in_client.get("/api/logs?limit=5")
    assert rv.status_code == 200
    data = rv.get_json()
    assert "items" in data
    assert "total" in data


def test_receive_log_and_detection(logged_in_client, sample_log_json):
    rv = logged_in_client.post("/api/log", json=sample_log_json)
    assert rv.status_code == 200
    assert rv.get_json().get("message")

    logs = logged_in_client.get("/api/logs?limit=10").get_json()
    assert logs["total"] >= 1

    alerts = logged_in_client.get("/api/alerts?limit=10").get_json()
    assert alerts["total"] >= 1


def test_dashboard_stats(logged_in_client):
    rv = logged_in_client.get("/api/stats/dashboard?hours=24")
    assert rv.status_code == 200
    data = rv.get_json()
    assert "kpis" in data
    assert "logs_hourly" in data
    assert "hour_labels" in data


def test_export_logs_csv_headers(logged_in_client):
    rv = logged_in_client.get("/export/logs.csv")
    assert rv.status_code == 200
    assert "text/csv" in (rv.headers.get("Content-Type") or "")
    body = rv.data.decode("utf-8-sig", errors="replace")
    assert "id,created_at" in body


def test_export_alerts_csv_headers(logged_in_client):
    rv = logged_in_client.get("/export/alerts.csv")
    assert rv.status_code == 200
    body = rv.data.decode("utf-8-sig", errors="replace")
    assert "severity" in body
