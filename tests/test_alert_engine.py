from __future__ import annotations

from types import SimpleNamespace

from detector.alert_engine import detect_alert


def test_failed_login_rule():
    log = SimpleNamespace(event_type="FAILED_LOGIN", ip_address="1.1.1.1")
    alerts = detect_alert(log)
    assert len(alerts) >= 1
    assert any(a.get("rule_name") == "failed_login" for a in alerts if isinstance(a, dict))


def test_suspicious_ip_rule():
    log = SimpleNamespace(event_type="LOGIN", ip_address="45.12.33.21")
    alerts = detect_alert(log)
    assert any(a.get("rule_name") == "suspicious_ip" for a in alerts if isinstance(a, dict))


def test_clean_login_no_alerts():
    log = SimpleNamespace(event_type="LOGIN", ip_address="192.168.1.1")
    assert detect_alert(log) == []
