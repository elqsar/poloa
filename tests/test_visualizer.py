from poloa.models import Config
from poloa.visualizer import LogVisualizer


def test_visualizer_title_and_monochrome_helpers(make_analyzer):
    analyzer = make_analyzer(
        ["2026-03-18 10:00:00 UTC:10.0.0.1(5432):alice@app:[100]:LOG:  ready"],
        name="helpers.log",
    )
    visualizer = LogVisualizer(
        analyzer,
        Config(color_scheme="monochrome", show_emojis=False),
    )

    assert visualizer._is_monochrome() is True
    assert visualizer._title("X", "Summary") == "Summary"


def test_render_summary_outputs_stable_sections(make_analyzer, rich_console):
    analyzer = make_analyzer(
        [
            "2026-03-18 10:00:00 UTC:10.0.0.1(5432):alice@app:[100]:ERROR:  duplicate key value violates unique constraint \"users_pkey\"",
            "2026-03-18 10:00:01 UTC:10.0.0.1(5432):alice@app:[101]:LOG:  duration: 4500.0 ms  statement: SELECT 1",
            "2026-03-18 10:00:02 UTC:10.0.0.1(5432):alice@app:[102]:LOG:  could not accept SSL connection: unknown protocol",
            "2026-03-18 10:00:03 UTC::@:[1345]:LOG:  checkpoint complete: wrote 1 buffers",
            "2026-03-18 10:00:04 UTC::@:[1345]:LOG:  automatic vacuum of table \"app.public.users\"",
            "2026-03-18 10:00:05 UTC:10.0.0.1(5432):alice@app:[700]:ERROR:  deadlock detected",
            "2026-03-18 10:00:05 UTC:10.0.0.1(5432):alice@app:[700]:DETAIL:  Process 111 waits for ShareLock on transaction 1; blocked by process 222.",
            "\tProcess 222 waits for ShareLock on transaction 2; blocked by process 111.",
            "\tProcess 111: UPDATE foo SET value = 1",
            "\tProcess 222: UPDATE bar SET value = 2",
        ],
        name="summary.log",
    )
    visualizer = LogVisualizer(
        analyzer,
        Config(color_scheme="monochrome", show_emojis=False, slow_query_threshold_ms=3000.0),
    )
    visualizer.console = rich_console()

    visualizer.render_summary()

    output = visualizer.console.export_text()
    assert "PostgreSQL Log Analysis Summary" in output
    assert "Overall Statistics" in output
    assert "Errors and Fatals" in output
    assert "Slow Queries (>3.0s)" in output
    assert "Connection Issues" in output
    assert "Deadlocks" in output
    assert "Additional Metrics" in output


def test_render_security_analysis_reports_threats_and_safe_state(make_analyzer, rich_console):
    analyzer = make_analyzer(
        [
            "2026-03-18 10:00:00 UTC:10.0.0.1(5432):alice@app:[100]:LOG:  could not accept SSL connection: unknown protocol",
            "2026-03-18 10:00:01 UTC:10.0.0.1(5432):alice@app:[101]:LOG:  invalid length of startup packet",
            "2026-03-18 10:00:02 UTC:10.0.0.2(5432):alice@app:[102]:LOG:  unsupported frontend protocol 123: server supports 3.0 to 3.0",
        ],
        name="security.log",
    )
    visualizer = LogVisualizer(analyzer, Config(show_emojis=False))
    visualizer.console = rich_console()

    visualizer.render_security_analysis(1)
    threat_output = visualizer.console.export_text(clear=True)

    visualizer.render_security_analysis(5)
    safe_output = visualizer.console.export_text()

    assert "Potential Security Threats (>1 connection issues)" in threat_output
    assert "10.0.0.1" in threat_output
    assert "MEDIUM" in threat_output
    assert "No IPs with more than 5 connection issues found" in safe_output


def test_render_constraint_violations_outputs_violation_and_empty_states(make_analyzer, rich_console):
    with_violations = make_analyzer(
        ["2026-03-18 10:00:00 UTC:10.0.0.1(5432):alice@app:[100]:ERROR:  duplicate key value violates unique constraint \"users_pkey\""],
        name="violations.log",
    )
    visualizer = LogVisualizer(with_violations, Config(show_emojis=False))
    visualizer.console = rich_console()

    visualizer.render_constraint_violations()
    violation_output = visualizer.console.export_text(clear=True)

    without_violations = make_analyzer(
        ["2026-03-18 10:00:00 UTC:10.0.0.1(5432):alice@app:[100]:LOG:  ready"],
        name="no-violations.log",
    )
    safe_visualizer = LogVisualizer(without_violations, Config(show_emojis=False))
    safe_visualizer.console = rich_console()

    safe_visualizer.render_constraint_violations()
    safe_output = safe_visualizer.console.export_text()

    assert "Database Constraint Violations" in violation_output
    assert "constraint violations detected" in violation_output
    assert "No constraint violations found" in safe_output
