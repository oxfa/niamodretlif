"""Exercise the strict JSON encoding used by data handoffs."""

from pathlib import Path

import pytest

from workflow_pipeline.pipeline_run.handoff_io import (
    read_strict_json,
    write_compact_json,
)


@pytest.mark.parametrize("value", [[], {"records": ["域", "a\nb", "on", [None, True, 7]]}])
def test_json_roundtrip_preserves_nested_values_and_text(tmp_path: Path, value):
    path = tmp_path / "records.json"
    write_compact_json(path, value)
    assert read_strict_json(path) == value
    assert path.read_bytes().endswith(b"\n")


@pytest.mark.parametrize("text", ['{"a": 1, "a": 2}', '{"a": 1e999}', '{"a": NaN}', 'date: now'])
def test_strict_json_rejects_invalid_documents(tmp_path, text):
    path = tmp_path / "records.json"
    path.write_text(text)
    with pytest.raises(ValueError):
        read_strict_json(path)
