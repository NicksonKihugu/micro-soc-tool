def detect_conn_threats(conn_log):
    alerts = []

    for record in conn_log:
        # Zeek can use "-" for missing values; skip records we cannot parse safely.
        try:
            dest_port = int(record.get("id.resp_p", -1))
            bytes_sent = int(record.get("orig_bytes", 0))
        except (TypeError, ValueError):
            continue

        if dest_port == 4444:
            alerts.append({
                "timestamp": record["ts"],
                "source_ip": record["id.orig_h"],
                "threat_type": "reverse_shell",
                "description": "Connection to suspicious port 4444"
            })

        if bytes_sent > 1000000:
            alerts.append({
                "timestamp": record["ts"],
                "source_ip": record["id.orig_h"],
                "threat_type": "large_transfer",
                "description": f"Large data transfer ({record['orig_bytes']} bytes) detected"
            })

    return alerts


def detect_dns_threats(dns_logs):
    alerts = []

    for record in dns_logs:
        src_ip = record.get("id.orig_h")
        domain = record.get("query", "")

        if len(domain) > 30:
            alerts.append({
                "threat_type": "suspicious_dns",
                "source_ip": src_ip,
                "domain": domain,
                "description": f"Suspicious long domain queried: {domain}"
            })

    return alerts


def detect_http_threats(http_logs):
    alerts = []

    for record in http_logs:
        src_ip = record.get("id.orig_h")
        uri = record.get("uri", "")
        agent = record.get("user_agent", "")
        agent_lower = agent.lower()

        if ".exe" in uri:
            alerts.append({
                "threat_type": "malware_download",
                "source_ip": src_ip,
                "url": uri,
                "user_agent": agent,
                "description": f"Executable file download detected: {uri}"
            })

        if "curl" in agent_lower or "wget" in agent_lower:
            alerts.append({
                "threat_type": "suspicious_user_agent",
                "source_ip": src_ip,
                "url": uri,
                "user_agent": agent,
                "description": f"Suspicious automated HTTP request: {uri}"
            })

    return alerts
