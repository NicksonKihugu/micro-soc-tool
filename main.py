import json
from pathlib import Path
from parser.parser import parser_zeek_log
from detection.rules import detect_conn_threats, detect_dns_threats, detect_http_threats
from classification.tier_classification import classify_threat
from generator.playbook_generator import generate_playbook


def main(log_dir, output_file):
    # Build log paths from the user-provided directory instead of string literals.
    log_base = Path(log_dir)
    conn_data = parser_zeek_log(log_base / "conn.log")
    dns_data = parser_zeek_log(log_base / "dns.log")
    http_data = parser_zeek_log(log_base / "http.log")

    conn_alerts = detect_conn_threats(conn_data)
    dns_alerts = detect_dns_threats(dns_data)
    http_alerts = detect_http_threats(http_data)

    alerts = conn_alerts + dns_alerts + http_alerts

    classified_alerts = [classify_threat(alert) for alert in alerts]

    # Generate one response playbook per classified alert.
    playbooks = [generate_playbook(alert) for alert in classified_alerts]

    with open(output_file, "w") as f:
        json.dump(playbooks, f, indent=4)


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--log", required=True)
    parser.add_argument("--output", required=True)

    args = parser.parse_args()

    main(args.log, args.output)
