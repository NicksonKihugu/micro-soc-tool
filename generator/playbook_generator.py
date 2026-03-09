PLAYBOOK = {
    "port_scan": [
        "Verify source IP reputation",
        "Check firewall logs",
        "Block IP if malicious activity confirmed"
    ],

    "large_transfer": [
        "Check destination IP",
        "Investigate possible data exfiltration",
        "Review host activity"
    ],

    "suspicious_dns": [
        "Check domain reputation",
        "Investigate host for malware",
        "Block domain if confirmed malicious"
    ],

    "malware_download": [
        "Isolate host from network",
        "Scan system for malware",
        "Block malicious domain or IP"
    ]
}


def generate_playbook(alert):
    threat_type = alert.get("threat_type")
    steps = PLAYBOOK.get(threat_type, ["Investigate manually"])

    playbook = {
        "threat_type": threat_type,
        "tier": alert.get("tier"),
        "source_ip": alert.get("source_ip"),
        "response_steps": steps
    }

    return playbook
