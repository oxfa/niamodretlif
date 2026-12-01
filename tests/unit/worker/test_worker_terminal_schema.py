"""Closed Worker terminal result schema."""

import json

import pytest

from workflow_pipeline.worker.worker_to_aggregate_manifest import (
    load_worker_aggregate_manifest,
)


def _failure(**changes):
    return json.dumps({
        "worker_id": "worker-1", "conclusion": "failure",
        "failure_reason": "fixture error", **changes,
    })


def test_terminal_failure_schema(tmp_path):
    handoff = tmp_path / "result.json"
    handoff.write_text(_failure(), encoding="utf-8")
    result = load_worker_aggregate_manifest(handoff, worker_id="worker-1")
    assert result.conclusion == "failure"
    assert result.failure_reason == "fixture error"


@pytest.mark.parametrize("changes", [
    {"worker_id": "worker-2"}, {"batch_id": "other"}, {"extra": "field"},
    {"failure_reason": " "}, {"cache": None},
])
def test_terminal_failure_rejects_invalid_documents(tmp_path, changes):
    handoff = tmp_path / "result.json"
    handoff.write_text(_failure(**changes), encoding="utf-8")
    with pytest.raises(ValueError):
        load_worker_aggregate_manifest(handoff, worker_id="worker-1")
