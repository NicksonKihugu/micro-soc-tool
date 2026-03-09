from detection.rules import (
    detect_conn_threats,
    detect_dns_threats,
    detect_http_threats,
)


def test_detect_conn_threats_flags_reverse_shell_and_large_transfer():
    conn_logs = [
        {
            "ts": "100.0",
            "id.orig_h": "10.0.0.10",
            "id.resp_p": "4444",
            "orig_bytes": "1500000",
        }
    ]

    alerts = detect_conn_threats(conn_logs)

    threat_types = {a["threat_type"] for a in alerts}
    assert "reverse_shell" in threat_types
    assert "large_transfer" in threat_types
    assert all(a["source_ip"] == "10.0.0.10" for a in alerts)


def test_detect_conn_threats_skips_invalid_numeric_values():
    conn_logs = [
        {
            "ts": "100.0",
            "id.orig_h": "10.0.0.10",
            "id.resp_p": "-",
            "orig_bytes": "-",
        }
    ]

    alerts = detect_conn_threats(conn_logs)
    assert alerts == []


def test_detect_dns_threats_flags_long_domain():
    dns_logs = [{"id.orig_h": "10.0.0.5", "query": "this-is-a-very-long-malicious-domain.example.com"}]

    alerts = detect_dns_threats(dns_logs)

    assert len(alerts) == 1
    assert alerts[0]["threat_type"] == "suspicious_dns"
    assert alerts[0]["source_ip"] == "10.0.0.5"


def test_detect_http_threats_flags_exe_and_automated_agent():
    http_logs = [{"id.orig_h": "10.0.0.7", "uri": "/payload.exe", "user_agent": "Wget/1.21"}]

    alerts = detect_http_threats(http_logs)

    threat_types = {a["threat_type"] for a in alerts}
    assert "malware_download" in threat_types
    assert "suspicious_user_agent" in threat_types
