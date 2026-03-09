from parser.parser import parser_zeek_log


def test_parser_zeek_log_parses_tab_delimited_records(tmp_path):
    log_file = tmp_path / "conn.log"
    log_file.write_text(
        "#separator \\x09\n"
        "#fields ts uid id.orig_h id.resp_p orig_bytes\n"
        "1.0\tabc\t10.0.0.1\t443\t150\n"
        "2.0\tdef\t10.0.0.2\t80\t300\n",
        encoding="utf-8",
    )

    records = parser_zeek_log(log_file)

    assert len(records) == 2
    assert records[0]["uid"] == "abc"
    assert records[1]["id.resp_p"] == "80"


def test_parser_zeek_log_returns_empty_list_for_missing_file(tmp_path, capsys):
    missing = tmp_path / "does-not-exist.log"

    records = parser_zeek_log(missing)

    assert records == []
    captured = capsys.readouterr()
    assert "not found" in captured.out
