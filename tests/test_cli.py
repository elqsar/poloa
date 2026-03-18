import csv
import json
from pathlib import Path

from poloa.cli import main


def test_cli_creates_default_json_output(cli_runner):
    with cli_runner.isolated_filesystem():
        log_path = Path("sample.log")
        log_path.write_text(
            "2026-03-18 10:00:00 UTC:10.0.0.1(5432):alice@app:[100]:LOG:  ready\n",
            encoding="utf-8",
        )

        result = cli_runner.invoke(main, [str(log_path)])

        assert result.exit_code == 0
        output_path = Path("log_analysis_summary.json")
        assert output_path.exists()
        data = json.loads(output_path.read_text(encoding="utf-8"))
        assert data["stats"]["parsed_lines"] == 1


def test_cli_format_and_export_all_override_config(cli_runner):
    with cli_runner.isolated_filesystem():
        log_path = Path("sample.log")
        log_path.write_text(
            "2026-03-18 10:00:00 UTC:10.0.0.1(5432):alice@app:[100]:LOG:  ready\n",
            encoding="utf-8",
        )
        config_path = Path("config.yaml")
        config_path.write_text(
            """
export:
  default_format: csv
  include_all_entries: false
""".strip()
            + "\n",
            encoding="utf-8",
        )

        result = cli_runner.invoke(main, [str(log_path), "--config", str(config_path), "--format", "json", "--export-all"])

        assert result.exit_code == 0
        output_path = Path("log_analysis_summary.json")
        assert output_path.exists()
        data = json.loads(output_path.read_text(encoding="utf-8"))
        assert "entries" in data
        assert len(data["entries"]) == 1


def test_cli_no_export_all_and_csv_branch_override_config(cli_runner):
    with cli_runner.isolated_filesystem():
        log_path = Path("sample.log")
        log_path.write_text(
            "\n".join(
                [
                    "2026-03-18 10:00:00 UTC:10.0.0.1(5432):alice@app:[100]:LOG:  ready",
                    "2026-03-18 10:00:01 UTC:10.0.0.2(5432):bob@other:[101]:ERROR:  boom",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        config_path = Path("config.yaml")
        config_path.write_text(
            """
export:
  default_format: json
  include_all_entries: true
""".strip()
            + "\n",
            encoding="utf-8",
        )

        json_result = cli_runner.invoke(
            main,
            [str(log_path), "--config", str(config_path), "--no-export-all"],
        )

        assert json_result.exit_code == 0
        summary_data = json.loads(Path("log_analysis_summary.json").read_text(encoding="utf-8"))
        assert "entries" not in summary_data

        csv_result = cli_runner.invoke(
            main,
            [str(log_path), "--config", str(config_path), "--format", "csv", "--output", "report.csv"],
        )

        assert csv_result.exit_code == 0
        with Path("report.csv").open(newline="", encoding="utf-8") as handle:
            rows = list(csv.DictReader(handle))

        assert len(rows) == 2
        assert rows[0]["message"] == "ready"
        assert rows[1]["level"] == "ERROR"
