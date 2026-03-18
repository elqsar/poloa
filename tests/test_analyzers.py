def test_extract_query_text_supports_execute_statement_and_plan(make_analyzer):
    analyzer = make_analyzer(
        ["2026-03-18 10:00:00 UTC:127.0.0.1(5432):alice@app:[100]:LOG:  ready"],
        name="extract.log",
    )

    assert analyzer._extract_query_text("duration: 5.1 ms  execute s1: SELECT 1") == "SELECT 1"
    assert analyzer._extract_query_text("duration: 5.1 ms  statement: SELECT 2") == "SELECT 2"
    assert analyzer._extract_query_text("duration: 5.1 ms  plan: Seq Scan on users") == "Seq Scan on users"


def test_parse_parameter_mapping_handles_values_with_commas(make_analyzer):
    analyzer = make_analyzer(
        ["2026-03-18 10:00:00 UTC:127.0.0.1(5432):alice@app:[100]:LOG:  ready"],
        name="params.log",
    )

    params = analyzer._parse_parameter_mapping("$1 = 'Doe, John', $2 = 'x', $3 = 'Paris, FR'")

    assert params == {1: "'Doe, John'", 2: "'x'", 3: "'Paris, FR'"}


def test_apply_parameters_replaces_known_placeholders_and_keeps_missing_ones(make_analyzer):
    analyzer = make_analyzer(
        ["2026-03-18 10:00:00 UTC:127.0.0.1(5432):alice@app:[100]:LOG:  ready"],
        name="apply.log",
    )

    expanded = analyzer._apply_parameters(
        "SELECT * FROM users WHERE id = $1 AND name = $2 AND state = $3",
        {1: "42", 2: "'Alice'"},
    )

    assert expanded == "SELECT * FROM users WHERE id = 42 AND name = 'Alice' AND state = $3"


def test_get_slow_queries_expands_parameters_and_sorts_descending(make_analyzer):
    analyzer = make_analyzer(
        [
            "2026-03-18 10:00:00 UTC:10.0.0.1(5432):alice@app:[100]:LOG:  duration: 3000.0 ms  execute s1: SELECT * FROM users WHERE id = $1 AND name = $2",
            "2026-03-18 10:00:00 UTC:10.0.0.1(5432):alice@app:[100]:DETAIL:  parameters: $1 = '42', $2 = 'Doe, John'",
            "2026-03-18 10:00:01 UTC:10.0.0.2(5432):bob@app:[101]:LOG:  duration: 5500.0 ms  statement: SELECT now()",
            "2026-03-18 10:00:02 UTC:10.0.0.2(5432):bob@app:[102]:LOG:  duration: 2500.0 ms  statement: SELECT 1",
        ],
        name="slow-queries.log",
    )

    slow_queries = analyzer.get_slow_queries(3000.0)

    assert [duration for duration, *_ in slow_queries] == [5500.0, 3000.0]
    assert slow_queries[0][3] == "SELECT now()"
    assert slow_queries[1][2] == "$1 = '42', $2 = 'Doe, John'"
    assert slow_queries[1][3] == "SELECT * FROM users WHERE id = '42' AND name = 'Doe, John'"


def test_get_errors_and_filter_helpers(make_analyzer):
    analyzer = make_analyzer(
        [
            "2026-03-18 10:00:00 UTC:10.0.0.1(5432):alice@app:[100]:ERROR:  boom",
            "2026-03-18 10:00:01 UTC:10.0.0.1(5432):alice@app:[101]:FATAL:  fail",
            "2026-03-18 10:00:02 UTC:10.0.0.2(5432):bob@other:[102]:LOG:  ok",
        ],
        name="filters.log",
    )

    errors = analyzer.get_errors()

    assert [entry.level for entry in errors] == ["ERROR", "FATAL"]
    assert len(analyzer.get_entries_by_ip("10.0.0.1")) == 2
    assert len(analyzer.get_entries_by_database("app")) == 2
    assert len(analyzer.get_entries_by_level("LOG")) == 1


def test_get_connection_checkpoint_vacuum_constraint_and_top_lists(make_analyzer):
    analyzer = make_analyzer(
        [
            "2026-03-18 10:00:00 UTC::@:[1345]:LOG:  checkpoint complete: wrote 1 buffers",
            "2026-03-18 10:00:01 UTC::@:[1345]:LOG:  automatic vacuum of table \"app.public.users\"",
            "2026-03-18 10:00:02 UTC:10.0.0.1(5432):alice@app:[100]:LOG:  could not accept SSL connection: unknown protocol",
            "2026-03-18 10:00:03 UTC:10.0.0.1(5432):alice@app:[101]:LOG:  invalid length of startup packet",
            "2026-03-18 10:00:04 UTC:10.0.0.2(5432):alice@app:[102]:ERROR:  duplicate key value violates unique constraint \"users_pkey\"",
        ],
        name="categories.log",
    )

    assert len(analyzer.get_connection_issues()) == 2
    assert len(analyzer.get_checkpoint_info()) == 1
    assert len(analyzer.get_vacuum_info()) == 1
    assert len(analyzer.get_constraint_violations()) == 1
    assert analyzer.get_top_ips(1) == [("10.0.0.1", 2)]
    assert analyzer.get_top_databases(1) == [("app", 3)]
    assert analyzer.get_top_users(1) == [("alice", 3)]


def test_get_deadlocks_extracts_related_process_info_and_context(make_analyzer):
    analyzer = make_analyzer(
        [
            "2026-03-18 10:00:00 UTC:10.0.0.1(5432):alice@app:[700]:ERROR:  deadlock detected",
            "2026-03-18 10:00:00 UTC:10.0.0.1(5432):alice@app:[700]:DETAIL:  Process 111 waits for ShareLock on transaction 1; blocked by process 222.",
            "\tProcess 222 waits for ShareLock on transaction 2; blocked by process 111.",
            "\tProcess 111: UPDATE foo SET value = 1",
            "\tProcess 222: UPDATE bar SET value = 2",
            "2026-03-18 10:00:00 UTC:10.0.0.1(5432):alice@app:[700]:CONTEXT:  while updating tuple (0,1) in relation \"foo\"",
            "2026-03-18 10:00:01 UTC:10.0.0.1(5432):alice@app:[701]:LOG:  done",
        ],
        name="deadlock.log",
    )

    deadlocks = analyzer.get_deadlocks()

    assert len(deadlocks) == 1
    deadlock = deadlocks[0]
    assert deadlock.database == "app"
    assert deadlock.process1_pid == "111"
    assert deadlock.process2_pid == "222"
    assert deadlock.process1_query == "UPDATE foo SET value = 1"
    assert deadlock.process2_query == "UPDATE bar SET value = 2"
    assert "Process 111 waits for ShareLock" in deadlock.lock_info
    assert deadlock.context == 'while updating tuple (0,1) in relation "foo"'
