from poloa.config import ConfigManager
from poloa.models import Config
from poloa.parser import PostgreSQLLogParser


def test_cli_merge_preserves_config_defaults_when_values_are_unset():
    config = Config(
        slow_query_threshold_ms=1234.0,
        security_threshold=7,
        default_export_format="csv",
        include_all_entries=True,
    )

    merged = ConfigManager.merge_cli_args(
        config,
        slow_query_threshold_ms=None,
        security_threshold=None,
        default_export_format=None,
        include_all_entries=None,
    )

    assert merged.slow_query_threshold_ms == 1234.0
    assert merged.security_threshold == 7
    assert merged.default_export_format == "csv"
    assert merged.include_all_entries is True


def test_parser_tracks_continuation_lines_separately(tmp_path):
    log_path = tmp_path / "multiline.log"
    log_path.write_text(
        "\n".join(
            [
                "2026-03-18 10:00:00 UTC:127.0.0.1(5432):alice@db:[100]:DETAIL:  Process 100 waits for lock",
                "\tProcess 101 waits for lock",
                "\tProcess 100: SELECT 1",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    parser = PostgreSQLLogParser(str(log_path)).parse_file()

    assert parser.stats["parsed_lines"] == 1
    assert parser.stats["continuation_lines"] == 2
    assert parser.stats["unparsed_lines"] == 0
    assert "Process 101 waits for lock" in parser.entries[0].message


def test_parser_supports_custom_patterns(tmp_path):
    log_path = tmp_path / "custom.log"
    log_path.write_text("2026-03-18 10:00:00|warn|hello custom parser\n", encoding="utf-8")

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
