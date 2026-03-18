from poloa.models import Config, DeadlockInfo, LogEntry


def test_log_entry_to_dict_excludes_raw_line():
    entry = LogEntry(
        timestamp="2026-03-18 10:00:00",
        timezone="UTC",
        ip="127.0.0.1",
        port="5432",
        user="alice",
        database="app",
        pid="123",
        level="ERROR",
        message="boom",
        raw_line="raw boom",
    )

    assert entry.to_dict() == {
        "timestamp": "2026-03-18 10:00:00",
        "timezone": "UTC",
        "ip": "127.0.0.1",
        "port": "5432",
        "user": "alice",
        "database": "app",
        "pid": "123",
        "level": "ERROR",
        "message": "boom",
    }


def test_deadlock_info_to_dict_includes_context():
    deadlock = DeadlockInfo(
        timestamp="2026-03-18 10:00:00",
        database="app",
        process1_pid="111",
        process2_pid="222",
        process1_query="UPDATE foo",
        process2_query="UPDATE bar",
        lock_info="Process 111 waits for lock",
        context="while updating tuple",
    )

    assert deadlock.to_dict() == {
        "timestamp": "2026-03-18 10:00:00",
        "database": "app",
        "process1_pid": "111",
        "process2_pid": "222",
        "process1_query": "UPDATE foo",
        "process2_query": "UPDATE bar",
        "lock_info": "Process 111 waits for lock",
        "context": "while updating tuple",
    }


def test_config_from_dict_flattens_nested_sections_and_ignores_unknown_keys():
    config = Config.from_dict(
        {
            "thresholds": {
                "slow_query_ms": 1250.0,
                "security_connection_failures": 12,
            },
            "display": {
                "color_scheme": "monochrome",
                "show_emojis": False,
                "max_items_per_table": 5,
            },
            "export": {
                "default_format": "csv",
                "include_all_entries": True,
            },
            "patterns": {
                "log_format": "custom",
                "custom_pattern": r"^x$",
            },
            "ignored": "value",
        }
    )

    assert config == Config(
        slow_query_threshold_ms=1250.0,
        security_threshold=12,
        color_scheme="monochrome",
        show_emojis=False,
        max_items_per_table=5,
        default_export_format="csv",
        include_all_entries=True,
        log_format="custom",
        custom_pattern=r"^x$",
    )


def test_config_to_dict_round_trips_to_expected_nested_shape():
    config = Config(
        slow_query_threshold_ms=1234.0,
        security_threshold=7,
        color_scheme="plain",
        show_emojis=False,
        max_items_per_table=3,
        default_export_format="csv",
        include_all_entries=True,
        log_format="custom",
        custom_pattern=r"^(?P<message>.+)$",
    )

    assert config.to_dict() == {
        "thresholds": {
            "slow_query_ms": 1234.0,
            "security_connection_failures": 7,
        },
        "display": {
            "color_scheme": "plain",
            "show_emojis": False,
            "max_items_per_table": 3,
        },
        "export": {
            "default_format": "csv",
            "include_all_entries": True,
        },
        "patterns": {
            "log_format": "custom",
            "custom_pattern": r"^(?P<message>.+)$",
        },
    }
