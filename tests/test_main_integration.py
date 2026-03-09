import json

from main import main


def _write_zeek_log(path, headers, rows):
    with open(path, "w", encoding="utf-8") as f:
        f.write("#separator \\x09\n")
        f.write("#fields " + " ".join(headers) + "\n")
        for row in rows:
            f.write("\t".join(row) + "\n")


def test_main_generates_classified_playbooks(tmp_path):
    log_dir = tmp_path / "zeek"
    log_dir.mkdir()
    output_file = tmp_path / "output.json"

    _write_zeek_log(
        log_dir / "conn.log",
        ["ts", "uid", "id.orig_h", "id.resp_p", "orig_bytes"],
        [["1.0", "u-1", "10.0.0.1", "4444", "2000000"]],
    )

    _write_zeek_log(
        log_dir / "dns.log",
        ["ts", "uid", "id.orig_h", "query"],
        [["2.0", "u-2", "10.0.0.2", "this-is-a-very-long-domain-name.example.com"]],
    )

    _write_zeek_log(
        log_dir / "http.log",
        ["ts", "uid", "id.orig_h", "uri", "user_agent"],
        [["3.0", "u-3", "10.0.0.3", "/dropper.exe", "curl/8.0"]],
    )

    main(str(log_dir), str(output_file))

    with open(output_file, "r", encoding="utf-8") as f:
        playbooks = json.load(f)

    threat_types = {p["threat_type"] for p in playbooks}
    assert "reverse_shell" in threat_types
    assert "large_transfer" in threat_types
    assert "suspicious_dns" in threat_types
    assert "malware_download" in threat_types
    assert "suspicious_user_agent" in threat_types

    by_type = {p["threat_type"]: p for p in playbooks}
    assert by_type["reverse_shell"]["tier"] == "Tier 3"
    assert by_type["large_transfer"]["tier"] == "Tier 2"
    assert by_type["suspicious_dns"]["tier"] == "Tier 2"
