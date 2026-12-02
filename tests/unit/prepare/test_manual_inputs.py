"""Tests for explicitly configured operator input files."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from workflow_pipeline.prepare.pipeline_config import PipelineConfigLoader
from workflow_pipeline.prepare.config import ManualInputsConfig
from workflow_pipeline.prepare.manual_inputs import load_manual_inputs


def test_manual_input_categories_read_the_exact_configured_files(
    tmp_path: Path, project_root: Path
) -> None:
    """Verify manual input categories read the exact configured files."""
    config_path = project_root / "config/block.yaml"
    payload = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    payload["prepare"] = {
        "manual_inputs": {
            "manually_selected_for_filtered": "ops/selected.list",
            "manually_excluded_from_sources": "ops/excluded.list",
            "manually_added": "ops/added.list",
        },
    }
    config = PipelineConfigLoader().load_payload(
        payload,
        config_namespace="direct",
        config_path=config_path,
    )
    files = config["manual_inputs"]
    expected_hosts = {
        "manually_selected_for_filtered": "selected.example.com",
        "manually_excluded_from_sources": "excluded.example.net",
        "manually_added": "added.example.org",
    }
    for category, host in expected_hosts.items():
        path = tmp_path / files[category]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"{host}\n", encoding="utf-8")

    loaded = load_manual_inputs(files, source_root=tmp_path)

    assert set(loaded.manually_selected_for_filtered_entries) == {
        "selected.example.com"
    }
    assert set(loaded.manually_excluded_from_sources_entries) == {
        "excluded.example.net"
    }
    assert set(loaded.manually_added_entries) == {"added.example.org"}


@pytest.mark.parametrize(
    "file_path",
    ["", ".", "../outside", "/absolute/path", "manual_inputs/../outside", "manual_inputs/"],
)
def test_manual_input_paths_must_be_relative_file_paths(file_path: str) -> None:
    """Verify manual input paths must be relative file paths."""
    with pytest.raises(ValueError, match="relative file path"):
        ManualInputsConfig(manually_added=file_path)


def test_manual_input_categories_cannot_share_one_file() -> None:
    """Verify manual input categories cannot share one file."""
    with pytest.raises(ValueError, match="file paths must be unique"):
        ManualInputsConfig(
            manually_selected_for_filtered="ops/shared.list",
            manually_excluded_from_sources="ops/shared.list",
        )


@pytest.mark.parametrize("is_directory", [False, True], ids=["missing", "directory"])
def test_configured_manual_input_must_be_a_file(tmp_path: Path, is_directory: bool) -> None:
    """Verify configured manual input must be a file."""
    listed_path = tmp_path / "listed-input"
    if is_directory:
        listed_path.mkdir()
        (listed_path / "direct.txt").write_text("ignored.example.com\n", encoding="utf-8")
    with pytest.raises(ValueError, match=r"manual input must be a file: .*listed-input"):
        load_manual_inputs({"manually_added": listed_path.name}, source_root=tmp_path)
