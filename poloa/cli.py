"""
Command-line interface for POLOA - PostgreSQL Log Analyzer.

This module provides the Click-based CLI that orchestrates
the parser, analyzer, visualizer, and exporter components.
"""

import click

from poloa.parser import PostgreSQLLogParser
from poloa.analyzers import LogAnalyzer
from poloa.visualizer import LogVisualizer
from poloa.exporter import LogExporter
from poloa.config import ConfigManager


@click.command()
@click.argument('log_file', type=click.Path(exists=True, readable=True))
@click.option('--output', '-o',
              help='Output file path (defaults to log_analysis_summary.<format>)')
@click.option('--format', '-f', type=click.Choice(['json', 'csv'], case_sensitive=False),
              default=None, help='Export format: json or csv (defaults to config or json)')
@click.option('--export-all/--no-export-all', default=None,
              help='Include all parsed log entries in JSON export (defaults to config)')
@click.option('--slow-query-threshold', '-t', default=None, type=float,
              help='Slow query threshold in milliseconds (defaults to config or 3000)')
@click.option('--security-threshold', '-s', default=None, type=int,
              help='Connection issue threshold for security alerts (defaults to config or 30)')
@click.option('--config', '-c', type=click.Path(exists=True, readable=True),
              help='Path to configuration file (YAML)')
def main(log_file, output, format, export_all, slow_query_threshold, security_threshold, config):
    """
    POLOA - PostgreSQL Log Analyzer CLI

    Parse and analyze PostgreSQL log files to extract statistics, errors, and slow queries.

    LOG_FILE: Path to the PostgreSQL log file to parse
    """
    # Load configuration
    config_obj = ConfigManager.load_config(config)

    # Merge CLI args with config (CLI args take precedence)
    config_obj = ConfigManager.merge_cli_args(
        config_obj,
        slow_query_threshold_ms=slow_query_threshold,
        security_threshold=security_threshold,
        include_all_entries=export_all,
        default_export_format=format.lower() if format else None
    )

    # Parse the log file
    parser = PostgreSQLLogParser(log_file, config=config_obj)
    parser.parse_file()

    # Create analyzer
    analyzer = LogAnalyzer(parser)

    # Create visualizer and render summary
    visualizer = LogVisualizer(analyzer, config_obj)
    visualizer.render_summary()

    # Create exporter and export based on format
    exporter = LogExporter(analyzer)
    export_format = config_obj.default_export_format.lower()

    if output is None:
        output = f'log_analysis_summary.{export_format}'

    # Export to the selected format
    if export_format == 'csv':
        exporter.export_to_csv(output)
    else:
        exporter.export_to_json(
            output,
            include_all=config_obj.include_all_entries,
            slow_query_threshold=config_obj.slow_query_threshold_ms
        )

    # Render security analysis
    visualizer.render_security_analysis(config_obj.security_threshold)

    # Render constraint violations
    visualizer.render_constraint_violations()


if __name__ == '__main__':
    main()
