import pytest
from click.testing import CliRunner
from rich.console import Console

from poloa.analyzers import LogAnalyzer
from poloa.models import Config
from poloa.parser import PostgreSQLLogParser


@pytest.fixture
def make_log_file(tmp_path):
    def _make_log_file(lines, name="sample.log"):
        path = tmp_path / name
        if isinstance(lines, str):
            content = lines
        else:
            content = "\n".join(lines)
            if content and not content.endswith("\n"):
                content += "\n"
        path.write_text(content, encoding="utf-8")
        return path

    return _make_log_file


@pytest.fixture
def make_config():
    def _make_config(**overrides):
        return Config(**overrides)

    return _make_config


@pytest.fixture
def make_parser(make_log_file):
    def _make_parser(lines, config=None, name="sample.log"):
        path = make_log_file(lines, name=name)
        return PostgreSQLLogParser(str(path), config=config).parse_file()

    return _make_parser


@pytest.fixture
def make_analyzer(make_parser):
    def _make_analyzer(lines, config=None, name="sample.log"):
        parser = make_parser(lines, config=config, name=name)
        return LogAnalyzer(parser)

    return _make_analyzer


@pytest.fixture
def rich_console():
    def _rich_console(width=160):
        return Console(record=True, width=width, force_terminal=False, color_system=None)

    return _rich_console


@pytest.fixture
def cli_runner():
    return CliRunner()
