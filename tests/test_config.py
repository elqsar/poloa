import yaml

from poloa import config as config_module
from poloa.config import ConfigManager
from poloa.models import Config


def test_load_config_from_explicit_path(tmp_path):
    config_path = tmp_path / "custom.yaml"
    config_path.write_text(
        """
thresholds:
  slow_query_ms: 1111.0
display:
  show_emojis: false
export:
  default_format: csv
""".strip()
        + "\n",
        encoding="utf-8",
    )

    config = ConfigManager.load_config(str(config_path))

    assert config.slow_query_threshold_ms == 1111.0
    assert config.show_emojis is False
    assert config.default_export_format == "csv"


def test_load_config_uses_first_existing_default_path(monkeypatch, tmp_path):
    first = tmp_path / "config-a.yaml"
    second = tmp_path / "config-b.yaml"
    first.write_text("thresholds:\n  slow_query_ms: 2222.0\n", encoding="utf-8")
    second.write_text("thresholds:\n  slow_query_ms: 9999.0\n", encoding="utf-8")

    monkeypatch.setattr(ConfigManager, "DEFAULT_CONFIG_PATHS", [str(first), str(second)])

    config = ConfigManager.load_config()

    assert config.slow_query_threshold_ms == 2222.0


def test_load_config_returns_defaults_for_bad_yaml(capsys, tmp_path):
    config_path = tmp_path / "broken.yaml"
    config_path.write_text("thresholds: [", encoding="utf-8")

    config = ConfigManager.load_config(str(config_path))

    captured = capsys.readouterr()
    assert isinstance(config, Config)
    assert config == Config()
    assert "Could not load config file" in captured.out


def test_load_yaml_file_without_yaml_dependency_returns_empty_dict(monkeypatch, capsys):
    monkeypatch.setattr(config_module, "YAML_AVAILABLE", False)

    loaded = ConfigManager._load_yaml_file("ignored.yaml")

    captured = capsys.readouterr()
    assert loaded == {}
    assert "PyYAML not installed" in captured.out


def test_merge_cli_args_preserves_defaults_when_values_are_unset():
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


def test_merge_cli_args_updates_known_fields_and_ignores_unknown_ones():
    config = Config()

    merged = ConfigManager.merge_cli_args(
        config,
        slow_query_threshold_ms=1500.0,
        include_all_entries=True,
        unknown_option="ignored",
    )

    assert merged.slow_query_threshold_ms == 1500.0
    assert merged.include_all_entries is True
    assert not hasattr(merged, "unknown_option")


def test_save_config_writes_nested_yaml_structure(tmp_path):
    config = Config(
        slow_query_threshold_ms=2222.0,
        security_threshold=9,
        color_scheme="monochrome",
        show_emojis=False,
        max_items_per_table=4,
        default_export_format="csv",
        include_all_entries=True,
        log_format="custom",
        custom_pattern=r"^x$",
    )
    output_path = tmp_path / "nested" / "config.yaml"

    ConfigManager.save_config(config, str(output_path))

    assert output_path.exists()
    assert yaml.safe_load(output_path.read_text(encoding="utf-8")) == config.to_dict()


def test_save_config_without_yaml_dependency_prints_error(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(config_module, "YAML_AVAILABLE", False)

    ConfigManager.save_config(Config(), str(tmp_path / "config.yaml"))

    captured = capsys.readouterr()
    assert "PyYAML not installed" in captured.out
