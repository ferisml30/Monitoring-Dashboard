def detect_alert(log):

    alerts = []

    if log.event_type == "FAILED_LOGIN":
        alerts.append(
            {
                "rule_name": "failed_login",
                "message": "Failed Login Attempt",
                "severity": "MEDIUM",
                "log_severity": "MEDIUM",
            }
        )

    suspicious_ips = [
        "45.12.33.21"
    ]

    if log.ip_address in suspicious_ips:
        alerts.append(
            {
                "rule_name": "suspicious_ip",
                "message": "Suspicious IP Detected",
                "severity": "HIGH",
                "log_severity": "HIGH",
            }
        )

    return alerts