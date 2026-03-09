TIER_MAP = {
    "port_scan": "Tier 1",
    "reverse_shell": "Tier 3",
    "large_transfer": "Tier 2",
    "connection_flood": "Tier 2",
    "suspicious_dns": "Tier 2",
    "malware_download": "Tier 3",
    "suspicious_user_agent": "Tier 2",
}


def classify_threat(alert):
    threat_type = alert.get("threat_type", "")
    # Default to Tier 1 when a threat type is unknown.
    tier = TIER_MAP.get(threat_type, "Tier 1")

    alert["tier"] = tier

    return alert
