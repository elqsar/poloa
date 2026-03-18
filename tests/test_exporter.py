import csv
import json

import pytest

from poloa.exporter import LogExporter


def test_export_to_json_summary_writes_expected_sections(tmp_path, make_analyzer):
    analyzer = make_analyzer(
        [
            "2026-03-18 10:00:00 UTC:10.0.0.1(5432):alice@app:[100]:ERROR:  duplicate key value violates unique constraint \"users_pkey\"",
            "2026-03-18 10:00:01 UTC:10.0.0.1(5432):alice@app:[101]:LOG:  duration: 4500.0 ms  statement: SELECT 1",
            "2026-03-18 10:00:02 UTC:10.0.0.1(5432):alice@app:[102]:LOG:  could not accept SSL connection: unknown protocol",
            "2026-03-18 10:00:03 UTC::@:[1345]:LOG:  checkpoint complete: wrote 1 buffers",
            "2026-03-18 10:00:04 UTC::@:[1345]:LOG:  automatic vacuum of table \"app.public.users\"",
        ],
        name="export-summary.log",
    )
    output_path = tmp_path / "summary.json"

    LogExporter(analyzer).export_to_json(str(output_path), include_all=False, slow_query_threshold=3000.0)

    data = json.loads(output_path.read_text(encoding="utf-8"))
    assert "stats" in data
    assert "errors" in data
    assert "slow_queries" in data
    assert "entries" not in data
    assert data["connection_issues_count"] == 1
    assert data["checkpoints_count"] == 1
    assert data["vacuums_count"] == 1


def test_export_to_json_include_all_writes_entries(tmp_path, make_analyzer):
    analyzer = make_analyzer(
        ["2026-03-18 10:00:00 UTC:10.0.0.1(5432):alice@app:[100]:LOG:  ready"],
        name="export-all.log",
    )
    output_path = tmp_path / "all.json"

    LogExporter(analyzer).export_to_json(str(output_path), include_all=True)

    data = json.loads(output_path.read_text(encoding="utf-8"))
    assert "entries" in data
    assert len(data["entries"]) == 1
    assert data["entries"][0]["message"] == "ready"


def test_export_to_csv_writes_header_and_rows(tmp_path, make_analyzer):
    analyzer = make_analyzer(
        [
            "2026-03-18 10:00:00 UTC:10.0.0.1(5432):alice@app:[100]:LOG:  ready",
            "2026-03-18 10:00:01 UTC:10.0.0.2(5432):bob@other:[101]:ERROR:  boom",
        ],
        name="export.csv.log",
    )
    output_path = tmp_path / "entries.csv"

    LogExporter(analyzer).export_to_csv(str(output_path))

    with output_path.open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))

    assert [row["message"] for row in rows] == ["ready", "boom"]
    assert rows[0]["database"] == "app"
    assert rows[1]["level"] == "ERROR"


def test_export_to_csv_with_no_entries_does_not_create_file(tmp_path, make_analyzer, capsys):
    analyzer = make_analyzer([], name="empty.log")
    output_path = tmp_path / "empty.csv"

    LogExporter(analyzer).export_to_csv(str(output_path))

    captured = capsys.readouterr()
    assert "No log entries to export" in captured.out
    assert not output_path.exists()


def test_export_to_html_is_not_implemented(make_analyzer):
    analyzer = make_analyzer(
        ["2026-03-18 10:00:00 UTC:10.0.0.1(5432):alice@app:[100]:LOG:  ready"],
        name="html.log",
    )

    with pytest.raises(NotImplementedError):
        LogExporter(analyzer).export_to_html("ignored.html")
