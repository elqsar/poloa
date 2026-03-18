from poloa.models import Config
from poloa.parser import PostgreSQLLogParser


def test_parse_line_parses_standard_postgresql_entry():
    parser = PostgreSQLLogParser("ignored.log")

    entry = parser.parse_line(
        "2026-03-18 10:00:00 UTC:127.0.0.1(5432):alice@app:[100]:error:  statement failed"
    )

    assert entry is not None
    assert entry.timestamp == "2026-03-18 10:00:00"
    assert entry.timezone == "UTC"
    assert entry.ip == "127.0.0.1"
    assert entry.port == "5432"
    assert entry.user == "alice"
    assert entry.database == "app"
    assert entry.pid == "100"
    assert entry.level == "ERROR"
    assert entry.message == "statement failed"


def test_parse_line_supports_missing_optional_fields():
    parser = PostgreSQLLogParser("ignored.log")

    entry = parser.parse_line("2026-03-18 10:00:00 UTC::@:[1345]:LOG:  checkpoint starting: time")

    assert entry is not None
    assert entry.ip is None
    assert entry.port is None
    assert entry.user is None
    assert entry.database is None
    assert entry.level == "LOG"


def test_parser_tracks_continuation_lines_separately(make_log_file):
    log_path = make_log_file(
        [
            "2026-03-18 10:00:00 UTC:127.0.0.1(5432):alice@db:[100]:DETAIL:  Process 100 waits for lock",
            "\tProcess 101 waits for lock",
            "\tProcess 100: SELECT 1",
        ],
        name="multiline.log",
    )

    parser = PostgreSQLLogParser(str(log_path)).parse_file()

    assert parser.stats["parsed_lines"] == 1
    assert parser.stats["continuation_lines"] == 2
    assert parser.stats["unparsed_lines"] == 0
    assert "Process 101 waits for lock" in parser.entries[0].message


def test_parser_counts_unparsed_lines_without_parent_entry(make_log_file):
    log_path = make_log_file(
        [
            "not a PostgreSQL line",
            "\tstill not attached to anything",
            "2026-03-18 10:00:00 UTC:127.0.0.1(5432):alice@app:[100]:LOG:  ready",
        ],
        name="unparsed.log",
    )

    parser = PostgreSQLLogParser(str(log_path)).parse_file()

    assert parser.stats["total_lines"] == 3
    assert parser.stats["parsed_lines"] == 1
    assert parser.stats["continuation_lines"] == 0
    assert parser.stats["unparsed_lines"] == 2


def test_parser_skips_blank_lines_when_counting_parse_results(make_log_file):
    log_path = make_log_file(
        "\n2026-03-18 10:00:00 UTC:127.0.0.1(5432):alice@app:[100]:LOG:  ready\n\n",
        name="blank-lines.log",
    )

    parser = PostgreSQLLogParser(str(log_path)).parse_file()

    assert parser.stats["total_lines"] == 3
    assert parser.stats["parsed_lines"] == 1
    assert parser.stats["unparsed_lines"] == 0


def test_parser_updates_level_database_user_and_ip_counts(make_log_file):
    log_path = make_log_file(
        [
            "2026-03-18 10:00:00 UTC:10.0.0.1(5432):alice@app:[100]:ERROR:  boom",
            "2026-03-18 10:00:01 UTC:10.0.0.1(5432):alice@app:[101]:LOG:  ok",
            "2026-03-18 10:00:02 UTC:10.0.0.2(5432):bob@other:[102]:FATAL:  fail",
        ],
        name="counts.log",
    )

    parser = PostgreSQLLogParser(str(log_path)).parse_file()

    assert parser.stats["level_counts"]["ERROR"] == 1
    assert parser.stats["level_counts"]["LOG"] == 1
    assert parser.stats["level_counts"]["FATAL"] == 1
    assert parser.stats["database_counts"]["app"] == 2
    assert parser.stats["user_counts"]["alice"] == 2
    assert parser.stats["ip_counts"]["10.0.0.1"] == 2


def test_parser_supports_custom_patterns(make_log_file):
    log_path = make_log_file("2026-03-18 10:00:00|warn|hello custom parser\n", name="custom.log")
    config = Config(
        log_format="custom",
        custom_pattern=r"^(?P<timestamp>[^|]+)\|(?P<level>[^|]+)\|(?P<message>.+)$",
    )

    parser = PostgreSQLLogParser(str(log_path), config=config).parse_file()

    assert parser.stats["parsed_lines"] == 1
    assert parser.stats["unparsed_lines"] == 0
    assert parser.entries[0].timestamp == "2026-03-18 10:00:00"
    assert parser.entries[0].level == "WARN"
    assert parser.entries[0].message == "hello custom parser"


def test_invalid_custom_pattern_falls_back_to_default_parser(capsys, make_log_file):
    log_path = make_log_file(
        "2026-03-18 10:00:00 UTC:127.0.0.1(5432):alice@app:[100]:LOG:  fallback worked\n",
        name="fallback.log",
    )
    config = Config(log_format="custom", custom_pattern=r"(")

    parser = PostgreSQLLogParser(str(log_path), config=config).parse_file()

    captured = capsys.readouterr()
    assert "Invalid custom log pattern" in captured.out
    assert parser.stats["parsed_lines"] == 1
    assert parser.entries[0].message == "fallback worked"
